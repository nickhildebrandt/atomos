// SPDX-License-Identifier: Apache-2.0

//! Mutual TLS between `atomos publish` and a machine's receiver (decision
//! 0098): the one connection versions are pushed over and a machine's
//! report read over, without a Management Server.
//!
//! Each side is held to a key the other knew before it connected:
//!
//! - **The machine, to the key its project made for it.** The project makes
//!   a P-384 key for each machine it pushes to, keeps it in its vault, and
//!   writes its public half beside its keys ([`Identity::generated`]); the
//!   machine's vault gives it the receiver at every boot. The receiver shows
//!   a certificate over it that it makes as it starts -- its dates and its
//!   name say nothing -- and the client takes the machine by that key alone
//!   ([`Pin`]): its `SubjectPublicKeyInfo`, byte for byte, as DANE-EE's
//!   `3 1 0` takes a server (RFC 7671 5.1), never a name or a chain -- as
//!   every peer taken by its key alone is ([`super::pinning`]): no chain
//!   built, a key refused told as `certificate_unknown`, the certificates
//!   bounded to one record's plaintext. Whoever answers at the machine's
//!   address with another key -- another machine of the project, an
//!   impostor -- is refused before the client shows anything, and a reboot
//!   changes nothing it accepts.
//! - **The client, to an administrator the machine admits.** A
//!   [`Receiver`] asks every client for a certificate, and completes no
//!   handshake with one that shows none or one [`admission::judged`]
//!   refuses: the judgement is made in the handshake itself, by the
//!   certificate's verification, so that nothing a client sends after it
//!   is read before it held. Which principal the certificate is for -- to
//!   push, or to read the report -- is what [`Receiver::accept`] answers.
//!
//! Both speak as atomos's machines speak with each other
//! ([`crate::policy::Peer::Own`], [`crate::policy::TLS_OWN`]): TLS 1.3 alone,
//! the key agreed in the highest post-quantum exchange alone,
//! `SecP384r1MLKEM1024`, under the 256-bit suites -- the client is one of
//! atomos's talking to one of atomos's servers, and no exception applies
//! between them (the owner, D-20261227-1555-8). No session
//! is resumed -- no ticket is issued and none is cached -- since a resumed
//! session shows no certificate again, and every connection is admitted
//! anew.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::fmt;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, PoisonError};

use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::{Id, PKey, Private};
use atomos_openssl::ssl::{
    ConnectConfiguration, Ssl, SslAcceptor, SslConnector, SslMethod, SslSessionCacheMode,
    SslVerifyMode,
};
use atomos_openssl::x509::X509StoreContextRef;
use atomos_secret::SecretString;

use super::admission::{self, Admission, Admitted, Credential, Refusal};
use super::pinning::{self, Expected, Judgement};
use super::revocation::{self, Checked, Slot, refusal};
use super::{Error, Stream, failed, unmade, unmet};
use crate::certificate::Certificate;
use crate::key::PrivateKey;
use crate::policy::Peer;
use crate::policy::keys::KeyKind;

/// The key a machine's receiver answers with: what its project makes for it
/// and keeps in its vault.
#[derive(Debug)]
pub struct Identity;

impl Identity {
    /// A new key of the register's [`KeyKind::Receiver`], of its purpose's
    /// algorithm: its private half as PKCS#8 in PEM, which the vault keeps
    /// and the receiver reads, and its public half as a
    /// `SubjectPublicKeyInfo` in PEM, which `atomos publish` takes the
    /// machine by ([`Pin::read`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot make or write it.
    pub fn generated() -> Result<(SecretString, String), Error> {
        let made = || -> Result<_, crate::Refused> {
            let key = PrivateKey::made(KeyKind::Receiver)?;
            Ok((key.pem()?, key.public()?.pem()?))
        };
        made().map_err(|why| Error::Unmade { why })
    }
}

/// The one key a client takes a machine by: the `SubjectPublicKeyInfo` of
/// the key its project made for it, DER-encoded.
#[derive(Clone, PartialEq, Eq)]
pub struct Pin {
    spki: Vec<u8>,
}

impl fmt::Debug for Pin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "Pin({})", self.fingerprint())
    }
}

impl Pin {
    /// The key `pem` holds, a public key in PEM as [`Identity::generated`]
    /// writes it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where it is no public key OpenSSL reads, or not
    /// one of P-384.
    pub fn read(pem: &str) -> Result<Self, Error> {
        let key = PKey::public_key_from_pem(pem.as_bytes()).map_err(unmade)?;
        Self::of(&key)
    }

    /// The key `der` is, its `SubjectPublicKeyInfo` DER-encoded as
    /// [`Pin::spki`] gives it: what a settings line carries in base64,
    /// where a file of its own would carry the PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where it is no public key OpenSSL reads;
    /// [`Error::Unkeyed`] where it is not one of P-384.
    pub fn of_spki(der: &[u8]) -> Result<Self, Error> {
        let key = PKey::public_key_from_der(der).map_err(unmade)?;
        Self::of(&key)
    }

    /// Its `SubjectPublicKeyInfo`, DER-encoded: what [`Pin::of_spki`]
    /// reads back.
    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The pin of `key`, which has to be a P-384 key.
    fn of<T: atomos_openssl::pkey::HasPublic>(key: &PKey<T>) -> Result<Self, Error> {
        if key.ec_curve() != Some(Nid::SECP384R1) {
            return Err(Error::Unkeyed);
        }
        Ok(Self {
            spki: key.public_key_to_der().map_err(unmade)?,
        })
    }

    /// Its fingerprint, as OpenSSH writes a key's: `SHA256:` and the
    /// SHA-256 of the `SubjectPublicKeyInfo` in base64 without padding --
    /// what a person compares, and what the journal says.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = crate::digest::standard(crate::digest::Standard::SpkiPin, &self.spki);
        format!("SHA256:{}", crate::base64::encode_unpadded(&digest))
    }
}

/// What a connection's verification found, for the handshake to answer
/// with once it ended: kept per connection, as OpenSSL's callback is the
/// connection's.
type Found<T> = Arc<Mutex<Option<T>>>;

/// The seconds since 1970 now, by the machine's clock.
fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// A machine's receiver of pushed versions: the server side of the mutual
/// TLS a push and a report are made over, under the key its project made
/// for it, admitting the administrators its image lists for its own
/// principals alone.
pub struct Receiver {
    acceptor: SslAcceptor,
    admitted: Arc<[Admitted]>,
    principals: Arc<[String]>,
    pin: Pin,
    /// What the key of the administrator who issued a client's
    /// certificate is asked of (decision 0415 item 6), or why nothing is.
    checked: Checked,
}

impl fmt::Debug for Receiver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Receiver")
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

impl Receiver {
    /// A receiver showing `certificate`, under `key` -- a P-384 key in
    /// PEM, as [`Identity::generated`] writes it, the certificate's --
    /// admitting `admitted` for `principals`. The certificate is the one
    /// `atomos-pki`'s pinned profile makes over the key (decision 0346): a
    /// client takes the key, not the certificate. The key of the
    /// administrator who issued a client's certificate is asked of the
    /// register's standing as `checked` says.
    ///
    /// # Errors
    ///
    /// [`Error::Unkeyed`] where `key` is no P-384 key, [`Error::Unmade`]
    /// where OpenSSL cannot read it, the certificate is not the key's, or
    /// the server cannot be made.
    pub fn new(
        certificate: &Certificate,
        key: &SecretString,
        admitted: Vec<Admitted>,
        principals: Vec<String>,
        checked: Checked,
    ) -> Result<Self, Error> {
        let key: PKey<Private> =
            PKey::private_key_from_pem(key.expose_secret().as_bytes()).map_err(unmade)?;
        let pin = Pin::of(&key)?;
        let made = (|| {
            // No session resumed, as every server of the policy's: one
            // shows no certificate again.
            let acceptor = super::server::acceptor(&certificate.x509, &key, Peer::Own)?;
            // No authority is trusted -- the acceptor's store is empty, and
            // nothing is put in it: what a client shows is judged by the
            // administrators' keys alone.
            Ok(acceptor.build())
        })();
        Ok(Self {
            acceptor: made.map_err(unmade)?,
            admitted: admitted.into(),
            principals: principals.into(),
            pin,
            checked,
        })
    }

    /// The key it answers with.
    #[must_use]
    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    /// The handshake of a client over `stream`: the connection and the
    /// admission it was made under, or why there is none. Nothing the
    /// client sends after its certificate is read before the certificate
    /// held. How long each step may take is the stream's to say.
    ///
    /// # Errors
    ///
    /// [`Error::Unadmitted`] where the client showed no certificate or one
    /// the machine does not take, [`Error::Revoked`] where the register
    /// does not hold the key of the administrator who issued it,
    /// [`Error::Unaccepted`] where the handshake failed otherwise,
    /// [`Error::Unmade`] where OpenSSL would not configure the connection.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<(Stream<S>, Admission), Error> {
        let found: Found<Result<Admission, Refusal>> = Arc::default();
        let slot = Slot::default();
        let mut ssl = Ssl::new(self.acceptor.context()).map_err(unmade)?;
        let (admitted, principals, judgement, source, standing) = (
            Arc::clone(&self.admitted),
            Arc::clone(&self.principals),
            Arc::clone(&found),
            self.checked.source().cloned(),
            Arc::clone(&slot),
        );
        ssl.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            move |_, context: &mut X509StoreContextRef| {
                let judged = judged(context, &admitted, &principals);
                // The administrator's key, once it was found to have
                // issued the certificate, asked of the register's standing.
                let held = match &judged {
                    Ok(admission) => source.as_ref().is_none_or(|source| {
                        administrator(&admitted, admission).is_some_and(|key| {
                            revocation::keyed(&**source, key, context, &standing)
                        })
                    }),
                    Err(_) => false,
                };
                *judgement.lock().unwrap_or_else(PoisonError::into_inner) = Some(judged);
                held
            },
        );
        let handshake = ssl.accept(stream);
        if let Some(revoked) = refusal("a client", &slot) {
            return Err(revoked);
        }
        let judged = found.lock().unwrap_or_else(PoisonError::into_inner).take();
        match handshake {
            // A handshake made is one whose certificate was judged and
            // held: none at all is taken as none shown.
            Ok(stream) => judged
                .unwrap_or(Err(Refusal::Shown))
                .map(|admission| (Stream::judged(stream, &slot, &self.checked), admission))
                .map_err(Error::Unadmitted),
            Err(error) => Err(match judged {
                Some(Err(refusal)) => Error::Unadmitted(refusal),
                _ => Error::Unaccepted { why: unmet(error) },
            }),
        }
    }
}

/// The key digest of the administrator `admission` names, as the register
/// names the subject ([`revocation::key_of`] of its Ed25519 key's
/// `SubjectPublicKeyInfo`).
fn administrator(admitted: &[Admitted], admission: &Admission) -> Option<revocation::Digest> {
    let administrator = admitted
        .iter()
        .find(|administrator| administrator.name == admission.administrator)?;
    let key = PKey::public_key_from_raw_bytes(&administrator.key, Id::ED25519).ok()?;
    Some(revocation::key_of(&key.public_key_to_der().ok()?))
}

/// What a receiver's verification of the certificate in `context` finds:
/// the client's own certificate alone, nothing above it, judged as
/// [`admission::judged`] judges one, now.
fn judged(
    context: &X509StoreContextRef,
    admitted: &[Admitted],
    principals: &[String],
) -> Result<Admission, Refusal> {
    if context.error_depth() != 0 {
        return Err(Refusal::Chained);
    }
    let certificate = context.current_cert().ok_or(Refusal::Shown)?;
    admission::judged_certificate(certificate, admitted, principals, now())
}

/// A client of a machine's receiver: as atomos's machines speak with each
/// other ([`Peer::Own`]), showing a [`Credential`] an administrator's key
/// issued, and taking the machine by its [`Pin`] alone.
pub struct Pinned {
    connector: SslConnector,
    pin: Pin,
    /// What the machine's key is asked of (decision 0415 item 6), or why
    /// nothing is.
    checked: Checked,
}

impl fmt::Debug for Pinned {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pinned")
            .field("pin", &self.pin)
            .finish_non_exhaustive()
    }
}

impl Pinned {
    /// A client taking the machine by `pin`, showing `credential`; the
    /// machine's key asked of the register's standing as `checked` says.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the client.
    pub fn new(pin: &Pin, credential: &Credential, checked: Checked) -> Result<Self, Error> {
        let made = (|| {
            let mut builder = SslConnector::builder(SslMethod::tls_client())?;
            super::spoken(&mut builder, Peer::Own.tls())?;
            builder.set_certificate(&credential.certificate)?;
            builder.set_private_key(&credential.key)?;
            builder.check_private_key()?;
            builder.set_session_cache_mode(SslSessionCacheMode::OFF);
            // No authority is trusted, and no chain is built or verified:
            // the machine is taken by its pin alone.
            pinning::by_key(&mut builder);
            Ok(builder.build())
        })();
        Ok(Self {
            connector: made.map_err(unmade)?,
            pin: pin.clone(),
            checked,
        })
    }

    /// A handshake with the machine `name` over `stream`: the connection,
    /// or why there is none. `name` is what an error calls the machine, and
    /// nothing else: the machine is taken by its key, so neither is it held
    /// to the name nor is the name sent -- no server name indication, which
    /// would say in the clear which machine is asked to whoever answers or
    /// listens.
    ///
    /// The client's certificate is judged after the client's last word of
    /// the handshake (TLS 1.3): a machine that refuses it says so on the
    /// connection's first read.
    ///
    /// # Errors
    ///
    /// [`Error::Impostor`] where the server answered with another key,
    /// [`Error::Revoked`] where the register holds the machine's key
    /// withdrawn,
    /// [`Error::Transport`] where the stream failed inside the handshake,
    /// [`Error::Unmet`] where the handshake failed otherwise,
    /// [`Error::Unmade`] where OpenSSL would not configure it.
    pub fn connect<S: Read + Write>(&self, name: &str, stream: S) -> Result<Stream<S>, Error> {
        let (configured, judgement) = self.configured()?;
        self.handshaken(name, configured, &judgement, stream)
    }

    /// A session of the client, set up to take the machine by its pin and
    /// to ask the pin of the register's standing as the client's `checked`
    /// says -- the machine's key has no chain to ask the list of: the
    /// session, and its judgement, which it keeps for its context's
    /// verification to find.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not configure it.
    fn configured(&self) -> Result<(ConnectConfiguration, Arc<Judgement>), Error> {
        pinning::session(
            &self.connector,
            Expected::Key(self.pin.spki.clone()),
            self.checked.source().cloned(),
        )
    }

    /// The handshake of `configured` with the machine `name` over
    /// `stream`, taken by `judgement`: the connection, or why there is
    /// none, as [`Pinned::connect`] answers.
    ///
    /// # Errors
    ///
    /// As [`Pinned::connect`]'s, but for [`Error::Unmade`].
    fn handshaken<S: Read + Write>(
        &self,
        name: &str,
        configured: ConnectConfiguration,
        judgement: &Judgement,
        stream: S,
    ) -> Result<Stream<S>, Error> {
        let handshake = configured.connect(name, stream);
        if let Some(revoked) = refusal(name, judgement.standing()) {
            return Err(revoked);
        }
        handshake
            .map(|ssl| Stream::judged(ssl, judgement.standing(), &self.checked))
            .map_err(|error| match judgement.refused() {
                // Whatever key it is: one that is not the pin is said by its
                // fingerprint.
                Some(shown) => Error::Impostor {
                    host: name.to_owned(),
                    answered: Pin { spki: shown.spki }.fingerprint(),
                    expected: self.pin.fingerprint(),
                },
                None => failed(name, error),
            })
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;

    use atomos_openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    use atomos_secret::{SecretBox, SecretString};
    use atomos_testkit::timeout::Timeout;

    use super::super::admission::tests::issued;
    use super::super::admission::{Admission, Admitted, Asked, Credential, Refusal};
    use super::super::{Error, Uninterrupted};
    use super::{Identity, Pin, Pinned, Receiver, now};
    use crate::certificate::Certificate;
    use crate::key::PrivateKey;

    /// The administrator `seed`'s key, as a seed, and its public half.
    fn administrator(seed: u8) -> (SecretBox<[u8; 32]>, [u8; 32]) {
        let key = atomos_openssl::pkey::PKey::private_key_from_raw_bytes(
            &[seed; 32],
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        let public = key
            .raw_public_key()
            .expect("its public half")
            .try_into()
            .expect("32 bytes");
        (SecretBox::new(Box::new([seed; 32])), public)
    }

    /// A credential `seed`'s administrator issues for `principal`, valid
    /// five minutes back and ten ahead.
    pub(in crate::tls) fn credential(seed: u8, principal: &str) -> Credential {
        let now = now();
        issued(
            &administrator(seed).0,
            &Asked {
                administrator: "ada",
                principal,
                from: now - 300,
                until: now + 600,
            },
        )
        .expect("issued")
    }

    /// The receiver of the machine `gw`, under a key of its own, admitting
    /// administrator 1 as `ada`: and the key's private half.
    pub(in crate::tls) fn receiver() -> (Receiver, SecretString, String) {
        let (key, public) = Identity::generated().expect("a key");
        let receiver = Receiver::new(
            &pinned("gw", &key),
            &key,
            vec![Admitted {
                name: "ada".to_owned(),
                key: administrator(1).1,
                until: now() + 86_400,
            }],
            vec!["update:gw".to_owned(), "report:gw".to_owned()],
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a receiver");
        (receiver, key, public)
    }

    /// `receiver` on a port of the loopback's, taking one connection: the
    /// line it reads answered with `heard` and the line, and closed as TLS
    /// closes one -- the admission, or why there was none.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn serving(receiver: Receiver) -> (u16, JoinHandle<Result<Admission, String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            let (accepted, _) = listener.accept().expect("a connection");
            let (tls, admission) = receiver
                .accept(Uninterrupted::new(accepted, Timeout::Answer.duration()))
                .map_err(|error| atomos_error::said(&error))?;
            let mut reader = BufReader::new(tls);
            let mut line = String::new();
            reader
                .read_line(&mut line)
                .map_err(|error| atomos_error::said(&error))?;
            let mut tls = reader.into_inner();
            tls.write_all(format!("heard {line}").as_bytes())
                .map_err(|error| atomos_error::said(&error))?;
            tls.close();
            Ok(admission)
        });
        (port, serving)
    }

    /// A connection to the loopback's `port`.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// What a client of `pin` showing `credential` hears at `port` once it
    /// said a line: the answer, or why there is none.
    fn asked(pin: &Pin, credential: &Credential, port: u16) -> Result<String, String> {
        let client = Pinned::new(pin, credential, crate::tls::revocation::tests::unchecked())
            .map_err(|error| atomos_error::said(&error))?;
        let mut tls = client
            .connect("gw", connected(port))
            .map_err(|error| atomos_error::said(&error))?;
        tls.write_all(b"manifest\n")
            .map_err(|error| atomos_error::said(&error))?;
        let mut answer = String::new();
        tls.read_to_string(&mut answer)
            .map_err(|error| atomos_error::said(&error))?;
        Ok(answer)
    }

    #[test]
    fn an_administrator_s_client_and_the_machine_s_receiver_take_each_other_by_their_keys() {
        let (receiver, _, public) = receiver();
        let pin = Pin::read(&public).expect("the pin");
        assert_eq!(receiver.pin(), &pin);
        let (port, serving) = serving(receiver);
        assert_eq!(
            asked(&pin, &credential(1, "update:gw"), port),
            Ok("heard manifest\n".to_owned())
        );
        assert_eq!(
            serving.join().expect("the receiver's thread"),
            Ok(Admission {
                administrator: "ada".to_owned(),
                principal: "update:gw".to_owned(),
            })
        );
        // The report's principal, as well.
        let (receiver, _, public) = self::receiver();
        let (port, serving) = serving_of(receiver);
        let pin = Pin::read(&public).expect("the pin");
        assert!(asked(&pin, &credential(1, "report:gw"), port).is_ok());
        assert_eq!(
            serving.join().expect("thread").expect("admitted").principal,
            "report:gw"
        );
    }

    /// [`serving`], by another name for a second receiver in one test.
    fn serving_of(receiver: Receiver) -> (u16, JoinHandle<Result<Admission, String>>) {
        serving(receiver)
    }

    #[test]
    fn a_machine_answering_with_another_key_is_refused_before_anything_is_said_to_it() {
        // The client of another machine's pin: the receiver is an impostor
        // to it, and it shows nothing -- the receiver never judges a
        // certificate.
        let (receiver, _, _) = receiver();
        let (_, _, elsewhere) = self::receiver();
        let (port, serving) = serving(receiver);
        let why = asked(
            &Pin::read(&elsewhere).expect("a pin"),
            &credential(1, "update:gw"),
            port,
        )
        .expect_err("refused");
        assert!(
            why.starts_with("TLS with gw: it answered with the key SHA256:"),
            "{why}"
        );
        assert!(
            why.contains("another machine, or one standing in its place"),
            "{why}"
        );
        let why = serving.join().expect("thread").expect_err("refused");
        assert!(why.starts_with("TLS with a client: "), "{why}");
        assert!(!why.contains("certificate is"), "{why}");
    }

    /// A machine of `key` presenting `chain` above its own certificate --
    /// which names the first of [`above`](super::super::device::tests::above)'s
    /// issuers as its own, so that a chain can be built of them -- as a
    /// server of atomos's own speaks, answering one connection on a port of
    /// its own: the port, and what it answered.
    fn machine(
        key: &atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        chain: &[atomos_openssl::x509::X509],
    ) -> (u16, JoinHandle<super::super::device::tests::Answered>) {
        use super::super::device::tests::{above, certificate};
        let own = certificate("gw", key, Some((&above(0, 0), key)));
        super::super::device::tests::peer(&own, key, chain)
    }

    /// What a client of `pin` is told by the machine at `port`: what it
    /// said, or why it was not spoken to; and how many certificates
    /// OpenSSL's own verification looked at, which the session's own
    /// verification callback, called for each, counts.
    fn counted(pin: &Pin, port: u16) -> (Result<String, Error>, usize) {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let client = Pinned::new(
            pin,
            &credential(1, "update:gw"),
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (mut configured, judgement) = client.configured().expect("a session");
        let verified = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&verified);
        configured.set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            seen.fetch_add(1, Ordering::SeqCst);
            true
        });
        let said = client
            .handshaken("gw", configured, &judgement, connected(port))
            .map(|mut tls| {
                let mut said = String::new();
                tls.read_to_string(&mut said).expect("its word");
                said
            });
        (said, verified.load(Ordering::SeqCst))
    }

    /// A key of P-384, and its pin.
    fn keyed() -> (
        atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        Pin,
    ) {
        let key = super::super::pinning::tests::p384();
        let pin = Pin::of(&key).expect("its pin");
        (key, pin)
    }

    /// Verifies: REQ-CRYPTO-283. Technique: partition. Oracle: specification.
    ///
    /// A machine is taken by its own key, refused by another, whether it
    /// sends nothing above its own certificate or issuers whose RFC 3779
    /// address blocks are malformed, and OpenSSL builds and verifies no
    /// chain: the session's own verification callback, which OpenSSL calls
    /// for every certificate it verifies, is never called (devicetlsleaf's
    /// counter). The twin, a chain of well-formed issuers asked of OpenSSL's
    /// own verification, the session's callback taking every certificate
    /// -- the form the client had -- shows the counter counting the chain
    /// walked.
    #[test]
    fn a_machine_is_taken_by_its_key_alone_whatever_it_sends_above_it() {
        use super::super::device::tests::{AUTHORITY, MALFORMED, MALFORMED_BLOCKS, above};
        let malformed: Vec<_> = (0..3)
            .map(|depth| above(depth, AUTHORITY | MALFORMED))
            .collect();
        for issuer in &malformed {
            let der = issuer.to_der().expect("its DER");
            let written = der
                .windows(MALFORMED_BLOCKS.len())
                .any(|bytes| bytes == MALFORMED_BLOCKS);
            assert!(written, "the malformed blocks in the issuer");
        }
        let (key, pin) = keyed();
        let (_, other) = keyed();
        for chain in [Vec::new(), malformed] {
            let (port, answered) = machine(&key, &chain);
            let (said, verified) = counted(&pin, port);
            assert_eq!(said.expect("spoken to"), "ok", "{} above", chain.len());
            assert_eq!(verified, 0, "certificates OpenSSL verified");
            assert_eq!(answered.join().expect("the machine"), Ok(()));
            let (port, answered) = machine(&key, &chain);
            let (said, verified) = counted(&other, port);
            assert!(
                matches!(said, Err(Error::Impostor { ref answered, .. }) if *answered == pin.fingerprint()),
                "{said:?}"
            );
            assert_eq!(verified, 0, "certificates OpenSSL verified");
            assert!(answered.join().expect("the machine").is_err());
        }
        // The twin: OpenSSL's own verification, every certificate taken,
        // over issuers it can read.
        let readable: Vec<_> = (0..3).map(|depth| above(depth, AUTHORITY)).collect();
        let (port, answered) = machine(&key, &readable);
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        super::super::spoken(&mut builder, crate::policy::Peer::Own.tls()).expect("spoken");
        let mut configured = builder.build().configure().expect("a session");
        configured.set_verify_hostname(false);
        let walked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let seen = std::sync::Arc::clone(&walked);
        configured.set_verify_callback(SslVerifyMode::PEER, move |_, _| {
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            true
        });
        assert!(configured.connect("gw", connected(port)).is_ok());
        let walked = walked.load(std::sync::atomic::Ordering::SeqCst);
        assert!(walked > readable.len(), "{walked} certificates verified");
        assert_eq!(answered.join().expect("the machine"), Ok(()));
    }

    #[test]
    fn a_client_without_an_admitted_administrator_s_certificate_is_refused_in_the_handshake() {
        // A key the machine does not admit, another machine's principal,
        // a certificate that has run out: each refused by the receiver in
        // the handshake, and the client told so on its first read --
        // nothing it said after its certificate read.
        let now = now();
        let ran_out = issued(
            &administrator(1).0,
            &Asked {
                administrator: "ada",
                principal: "update:gw",
                from: now - 900,
                until: now - 300,
            },
        )
        .expect("issued");
        for (shown, refusal) in [
            (credential(2, "update:gw"), "issued by no administrator"),
            (credential(1, "update:other"), "for \"update:other\""),
            (ran_out, "was valid until"),
        ] {
            let (receiver, _, public) = receiver();
            let (port, serving) = serving(receiver);
            let why =
                asked(&Pin::read(&public).expect("a pin"), &shown, port).expect_err("refused");
            assert!(!why.contains("heard"), "{why}");
            let why = serving.join().expect("thread").expect_err("refused");
            assert!(
                why.starts_with("TLS with a client: the client's certificate")
                    && why.contains(refusal),
                "{refusal}: {why}"
            );
        }
    }

    /// Requirement: a machine's receiver agrees with an administrator's
    /// client as atomos's machines agree with each other -- the highest
    /// post-quantum exchange alone, TLS 1.3 alone -- and refuses a client
    /// that shows no certificate, or offers the middle level, a classical
    /// group or TLS 1.2 alone (D-20261227-1555-8: between atomos machines
    /// the highest alone, and no exception). Technique: OpenSSL's own
    /// client, trusting anything, offering one thing less each time.
    /// Oracle: the receiver's refusal.
    #[test]
    fn a_client_that_shows_no_certificate_or_speaks_less_than_the_policy_is_refused() {
        for (groups, version, what) in [
            (crate::policy::HIGHEST, None, "no certificate"),
            (crate::policy::HIGHEST, Some(SslVersion::TLS1_2), "TLS 1.2"),
            (crate::policy::MIDDLE, None, "the middle level"),
            ("X25519:P-384", None, "a classical group"),
        ] {
            let (receiver, _, _) = receiver();
            let (port, serving) = serving(receiver);
            let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
            builder.set_verify(SslVerifyMode::NONE);
            builder.set_groups_list(groups).expect("its groups");
            if let Some(version) = version {
                builder
                    .set_max_proto_version(Some(version))
                    .expect("its version");
            }
            let client = builder.build().connect("gw", connected(port));
            // TLS 1.3 ends the client's handshake before the server judged
            // it: the refusal is read.
            if let Ok(mut tls) = client {
                let _ = tls.write_all(b"manifest\n");
                let mut answer = String::new();
                assert!(tls.read_to_string(&mut answer).is_err(), "{what}: {answer}");
            }
            let why = serving.join().expect("thread").expect_err("refused");
            assert!(why.starts_with("TLS with a client: "), "{what}: {why}");
            let certificate = why.contains("certificate");
            assert_eq!(certificate, what == "no certificate", "{what}: {why}");
        }
    }

    /// Requirement: the administrator's client speaks as atomos's machines
    /// speak with each other, the policy's `TLS_OWN` -- TLS 1.3 alone, and
    /// no exception (D-20261222-2056-2, D-20261227-1555-8) -- and so refuses
    /// a machine that answers with TLS 1.2 before its key is judged. Technique: one server of TLS 1.2 alone,
    /// OpenSSL's own. Oracle: RFC 9846 appendix E -- a client whose oldest
    /// version is newer than the server's ends with `protocol_version`.
    #[test]
    fn the_administrator_s_client_refuses_a_machine_that_speaks_tls_1_2() {
        let temporary = super::super::tests::directory("pinned-old");
        let at = temporary.path();
        super::super::tests::certificates(at, "gw");
        let server = super::super::tests::Server::start(at, &["-tls1_2", "-groups", "P-256"]);
        let (_, _, public) = receiver();
        let why = asked(
            &Pin::read(&public).expect("a pin"),
            &credential(1, "update:gw"),
            server.port(),
        )
        .expect_err("refused");
        assert!(
            why.starts_with("TLS with gw") && why.contains("protocol version"),
            "{why}"
        );
    }

    #[test]
    fn a_chain_shown_above_an_admission_is_refused() {
        // The administrator's key issues an authority of the client's own,
        // which issues the certificate it shows, the authority beside it:
        // an admission is one certificate, and nothing above it is taken.
        use atomos_openssl::asn1::Asn1Time;
        use atomos_openssl::hash::MessageDigest;
        use atomos_openssl::pkey::PKey;
        use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
        use atomos_openssl::x509::{X509, X509NameBuilder};
        let administrator = atomos_openssl::pkey::PKey::private_key_from_raw_bytes(
            &[1; 32],
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        let name = |common: &str| {
            let mut name = X509NameBuilder::new().expect("a name");
            name.append_entry_by_nid(atomos_openssl::nid::Nid::COMMONNAME, common)
                .expect("named");
            name.build().expect("the name")
        };
        let certified = |subject: &str,
                         issuer: &str,
                         key: &PKey<atomos_openssl::pkey::Private>,
                         signer: &PKey<atomos_openssl::pkey::Private>,
                         authority: bool| {
            let mut builder = X509::builder().expect("a builder");
            builder.set_version(2).expect("v3");
            builder.set_subject_name(&name(subject)).expect("subject");
            builder.set_issuer_name(&name(issuer)).expect("issuer");
            builder.set_pubkey(key).expect("key");
            let now = now();
            builder
                .set_not_before(Asn1Time::from_unix(now - 60).expect("t").as_ref())
                .expect("from");
            builder
                .set_not_after(Asn1Time::from_unix(now + 600).expect("t").as_ref())
                .expect("until");
            if authority {
                builder
                    .append_extension(BasicConstraints::new().critical().ca().build().expect("bc"))
                    .expect("bc");
            } else {
                let principal = SubjectAlternativeName::new()
                    .uri("update:gw")
                    .build()
                    .expect("san");
                builder.append_extension(principal).expect("san");
            }
            let digest = if signer.id() == atomos_openssl::pkey::Id::ED25519 {
                MessageDigest::null()
            } else {
                MessageDigest::sha384()
            };
            builder.sign(signer, digest).expect("signed");
            builder.build()
        };
        let curve =
            atomos_openssl::ec::EcGroup::from_curve_name(atomos_openssl::nid::Nid::SECP384R1)
                .expect("P-384");
        let middle = PKey::generate_ec(&curve).expect("a key");
        let leaf = PKey::generate_ec(&curve).expect("a key");
        let authority = certified("middle", "ada", &middle, &administrator, true);
        let shown = certified("leaf", "middle", &leaf, &middle, false);
        let (receiver, _, _) = receiver();
        let (port, serving) = serving(receiver);
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        // The one group an atomos machine agrees, so that the chain is what
        // is judged.
        builder
            .set_groups_list(crate::policy::HIGHEST)
            .expect("the group");
        builder.set_verify(SslVerifyMode::NONE);
        builder.set_certificate(&shown).expect("its certificate");
        builder.add_extra_chain_cert(authority).expect("the chain");
        builder.set_private_key(&leaf).expect("its key");
        if let Ok(mut tls) = builder.build().connect("gw", connected(port)) {
            let _ = tls.write_all(b"manifest\n");
            let mut answer = String::new();
            assert!(tls.read_to_string(&mut answer).is_err(), "{answer}");
        }
        let why = serving.join().expect("thread").expect_err("refused");
        assert_eq!(
            why,
            format!("TLS with a client: {}", Refusal::Chained),
            "{why}"
        );
    }

    #[test]
    fn the_receiver_agrees_the_server_profile_s_hybrid_and_suite_with_its_client() {
        // The bytes the client said carry no name of the machine's.
        struct Recorded {
            stream: Uninterrupted<TcpStream>,
            said: Vec<u8>,
        }
        impl std::io::Read for Recorded {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                self.stream.read(buffer)
            }
        }
        impl std::io::Write for Recorded {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                let written = self.stream.write(bytes)?;
                self.said.extend_from_slice(&bytes[..written]);
                Ok(written)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.stream.flush()
            }
        }
        let (receiver, _, public) = receiver();
        let (port, serving) = serving(receiver);
        let client = Pinned::new(
            &Pin::read(&public).expect("the pin"),
            &credential(1, "update:gw"),
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        assert!(format!("{client:?}").starts_with("Pinned { pin: Pin(SHA256:"));
        // A name long enough that no random byte of a hello spells it.
        let name = "a-machine-whose-name-no-hello-carries";
        let mut tls = client
            .connect(
                name,
                Recorded {
                    stream: connected(port),
                    said: Vec::new(),
                },
            )
            .expect("a connection");
        tls.write_all(b"asked\n").expect("asked");
        let mut answer = String::new();
        tls.read_to_string(&mut answer).expect("answered");
        // The group the session agreed, as OpenSSL names it.
        assert_eq!(tls.0.ssl().group_name(), Some("SecP384r1MLKEM1024"));
        let said = &tls.get_mut().said;
        assert!(
            !said
                .windows(name.len())
                .any(|window| window == name.as_bytes()),
            "the client said the machine's name in the clear"
        );
        assert!(serving.join().expect("thread").is_ok());
    }

    #[test]
    fn only_a_p_384_key_makes_a_receiver_or_a_pin_and_nothing_says_a_secret() {
        let ed25519 = atomos_openssl::pkey::PKey::generate_ed25519().expect("a key");
        let private = SecretString::from(
            String::from_utf8(
                ed25519
                    .private_key_to_pem_pkcs8()
                    .expect("pem")
                    .expose_secret()
                    .to_vec(),
            )
            .expect("text"),
        );
        let carrier = super::super::server::certified(
            "gw",
            &PrivateKey::read_pem(private.expose_secret().as_bytes()).expect("a key"),
        )
        .expect("a certificate");
        let refused = Receiver::new(
            &carrier,
            &private,
            Vec::new(),
            Vec::new(),
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(refused, Error::Unkeyed), "{refused:?}");
        assert_eq!(refused.to_string(), "the key is not one of P-384");
        let public = String::from_utf8(ed25519.public_key_to_pem().expect("pem")).expect("text");
        assert!(matches!(Pin::read(&public), Err(Error::Unkeyed)));
        assert!(matches!(Pin::read("no key"), Err(Error::Unmade { .. })));
        let unread = Receiver::new(
            &carrier,
            &SecretString::from("no key"),
            Vec::new(),
            Vec::new(),
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(unread, Error::Unmade { .. }), "{unread:?}");
        let (receiver, key, _) = receiver();
        let said = format!("{receiver:?}");
        assert!(said.starts_with("Receiver { pin: Pin(SHA256:"), "{said}");
        assert!(!said.contains(&key.expose_secret()[30..60]));
        // A certificate of another key than the receiver's makes none.
        let (other, _) = Identity::generated().expect("a key");
        let mismatched = Receiver::new(
            &pinned("gw", &other),
            &key,
            Vec::new(),
            Vec::new(),
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(mismatched, Error::Unmade { .. }), "{mismatched:?}");
    }

    /// The receiver `name`'s certificate over `key`, signed by it: what
    /// `atomos-pki`'s pinned profile makes, as the test world's server's
    /// certificate is made.
    pub(in crate::tls) fn pinned(name: &str, key: &SecretString) -> Certificate {
        let key = PrivateKey::read_pem(key.expose_secret().as_bytes()).expect("a key");
        super::super::server::certified(name, &key).expect("a certificate")
    }

    /// Verifies: REQ-BACKUP-210 -- a pin carried as its
    /// `SubjectPublicKeyInfo` -- a line of settings in base64 -- is the very
    /// pin its PEM is, and only a P-384 key's. Technique: partition.
    /// Oracle: specification (RFC 5280's `SubjectPublicKeyInfo`, the pin's
    /// one curve).
    #[test]
    fn a_pin_reads_back_from_its_der_as_from_its_pem_and_of_p_384_alone() {
        let (receiver, _, public) = receiver();
        let pin = Pin::read(&public).expect("a pin");
        assert_eq!(&pin, receiver.pin());
        let again = Pin::of_spki(pin.spki()).expect("read back");
        assert_eq!(again, pin);
        assert_eq!(again.fingerprint(), pin.fingerprint());
        let ed25519 = atomos_openssl::pkey::PKey::generate_ed25519().expect("a key");
        let other = ed25519.public_key_to_der().expect("der");
        assert!(matches!(Pin::of_spki(&other), Err(Error::Unkeyed)));
        assert!(matches!(Pin::of_spki(b"no key"), Err(Error::Unmade { .. })));
    }

    /// The digest the register names administrator `seed` by: its Ed25519
    /// key's `SubjectPublicKeyInfo`'s.
    fn administrator_s_key_digest(seed: u8) -> [u8; 32] {
        let key = atomos_openssl::pkey::PKey::public_key_from_raw_bytes(
            &administrator(seed).1,
            atomos_openssl::pkey::Id::ED25519,
        )
        .expect("a key");
        super::super::revocation::key_of(&key.public_key_to_der().expect("its key"))
    }

    /// Verifies: REQ-REVOCATION-23. Technique: decision-table. Oracle: specification.
    ///
    /// By decision 0415 item 6 as the coordinator amended it on 2026-12-29:
    /// until a table is there, no table and a table without an
    /// administrator's row are two answers. No table admits every
    /// administrator, said not known; a table that holds one
    /// administrator's row and not another's refuses the other alone.
    /// Neither locks every administrator out.
    #[test]
    fn no_table_admits_every_administrator_and_a_missing_row_refuses_that_one_alone() {
        use std::os::unix::net::UnixStream;
        use std::sync::Arc;

        use super::super::revocation::tests::{AS_OF, Fake};
        use super::super::revocation::{Reason, Source, Verdict, key_of};

        let (_, key, public) = receiver();
        let pin = Pin::read(&public).expect("the pin");
        let pushed = |source: &Arc<Fake>, (seed, name): (u8, &str)| {
            let receiver = Receiver::new(
                &pinned("gw", &key),
                &key,
                [(1, "ada"), (2, "bob")]
                    .into_iter()
                    .map(|(seed, name)| Admitted {
                        name: name.to_owned(),
                        key: self::administrator(seed).1,
                        until: now() + 86_400,
                    })
                    .collect(),
                vec!["update:gw".to_owned()],
                source.checked(),
            )
            .expect("a receiver");
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || {
                receiver.accept(far).map(|(mut tls, _)| {
                    let mut line = [0_u8; 1];
                    let _ = tls.read(&mut line);
                    tls.revocation().map(|judged| judged.verdict)
                })
            });
            let at = now();
            let granted = issued(
                &administrator(seed).0,
                &Asked {
                    administrator: name,
                    principal: "update:gw",
                    from: at - 300,
                    until: at + 600,
                },
            )
            .expect("issued");
            let client = Pinned::new(&pin, &granted, source.checked()).expect("a client");
            if let Ok(mut tls) = client.connect("gw", near) {
                let _ = tls.write_all(b"m");
                let mut byte = [0_u8; 1];
                let _ = tls.read(&mut byte);
                tls.close();
            }
            accepted.join().expect("the receiver")
        };
        let none = Fake::new(None, &[]);
        for pusher in [(1, "ada"), (2, "bob")] {
            assert_eq!(
                pushed(&none, pusher).expect("admitted"),
                Some(Verdict::Unknown {
                    reason: Reason::NoList
                })
            );
        }
        let held = [key_of(&pin.spki), administrator_s_key_digest(1)];
        let table = Fake::new(Some(&held), &[]);
        assert_eq!(
            pushed(&table, (1, "ada")).expect("admitted"),
            Some(Verdict::NotRevoked {
                source: Source::Register,
                as_of: AS_OF
            })
        );
        match pushed(&table, (2, "bob")) {
            Err(Error::Revoked { authority, .. }) => assert_eq!(authority, Source::Register),
            other => panic!("bob refused as revoked, not {other:?}"),
        }
    }

    /// Verifies: REQ-REVOCATION-23. Technique: fault-injection. Oracle: specification.
    ///
    /// A pinned client whose receiver is gone before it answers fails by
    /// its transport: no key was shown, so it names no impostor, and none
    /// was judged, so it names no revocation.
    #[test]
    fn a_pinned_client_whose_receiver_is_gone_fails_by_its_transport() {
        use std::os::unix::net::UnixStream;

        let (_, _, public) = receiver();
        let pin = Pin::read(&public).expect("the pin");
        let client = Pinned::new(
            &pin,
            &credential(1, "update:gw"),
            super::super::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (near, far) = UnixStream::pair().expect("a pair");
        drop(far);
        match client.connect("gw", near) {
            Err(Error::Transport { host, .. }) => assert_eq!(host, "gw"),
            other => panic!("failed by its transport, not {:?}", other.map(|_| ())),
        }
    }

    /// Verifies: REQ-REVOCATION-23. Technique: partition. Oracle: specification.
    ///
    /// Its classes are: the register holds both keys, not the
    /// administrator's, not the machine's. By decision 0415 item 6:
    /// a key without a chain -- the administrator's who issued the client's
    /// certificate, the machine's a client takes it by -- stands where the
    /// register's table holds it, and is refused, named, where it does not.
    #[test]
    fn a_receiver_and_its_client_refuse_a_key_the_register_does_not_hold() {
        use std::os::unix::net::UnixStream;

        use super::super::revocation::tests::{AS_OF, Fake};
        use super::super::revocation::{Source, Verdict, key_of};

        let (_, key, public) = receiver();
        let pin = Pin::read(&public).expect("the pin");
        let machine = key_of(&pin.spki);
        let administrator = administrator_s_key_digest(1);
        let handshake = |held: &[[u8; 32]]| {
            let source = Fake::new(Some(held), &[]);
            let receiver = Receiver::new(
                &pinned("gw", &key),
                &key,
                vec![Admitted {
                    name: "ada".to_owned(),
                    key: self::administrator(1).1,
                    until: now() + 86_400,
                }],
                vec!["update:gw".to_owned()],
                source.checked(),
            )
            .expect("a receiver");
            let (near, far) = UnixStream::pair().expect("a pair");
            let accepted = std::thread::spawn(move || {
                receiver.accept(far).map(|(mut tls, _)| {
                    let mut line = [0_u8; 1];
                    let _ = tls.read(&mut line);
                    tls.revocation().map(|judged| judged.verdict)
                })
            });
            let client =
                Pinned::new(&pin, &credential(1, "update:gw"), source.checked()).expect("a client");
            // TLS 1.3's client is done before the receiver has judged its
            // certificate: a read after its line hears the receiver's word.
            let connected = client.connect("gw", near).map(|mut tls| {
                let _ = tls.write_all(b"m");
                let verdict = tls.revocation().map(|judged| judged.verdict);
                let mut byte = [0_u8; 1];
                let heard = tls
                    .read(&mut byte)
                    .err()
                    .map(|error| atomos_error::said(&error));
                tls.close();
                (verdict, heard)
            });
            let accepted = accepted.join().expect("the receiver");
            (connected, accepted)
        };
        let standing_as_of = Some(Verdict::NotRevoked {
            source: Source::Register,
            as_of: AS_OF,
        });
        let (client, server) = handshake(&[machine, administrator]);
        assert_eq!(client.expect("taken").0, standing_as_of);
        assert_eq!(server.expect("admitted"), standing_as_of);
        // Each refusal is heard by the other side as TLS's
        // `certificate_revoked` alert.
        let (client, server) = handshake(&[machine]);
        let (_, heard) = client.expect("the client's own handshake done");
        let alert = heard.expect("the client heard the refusal");
        assert!(alert.contains("certificate revoked"), "{alert}");
        let server = server.expect_err("refused");
        assert!(
            server
                .to_string()
                .contains("the project's admission register"),
            "{}",
            atomos_error::said(&server)
        );
        match server {
            Error::Revoked {
                peer, authority, ..
            } => {
                assert_eq!((peer.as_str(), authority), ("a client", Source::Register));
            }
            other => panic!("refused as revoked, not {other:?}"),
        }
        let (client, server) = handshake(&[administrator]);
        let alert = server
            .expect_err("the receiver heard the refusal")
            .to_string();
        assert!(alert.contains("certificate revoked"), "{alert}");
        match client {
            Err(Error::Revoked {
                peer,
                subject,
                authority,
                as_of,
            }) => {
                assert_eq!(
                    (peer.as_str(), authority, as_of),
                    ("gw", Source::Register, AS_OF)
                );
                assert_eq!(
                    subject,
                    format!("the key {}", atomos_hexadecimal::encode(machine))
                );
            }
            other => panic!("refused as revoked, not {other:?}"),
        }
    }
}
