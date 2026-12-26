// SPDX-License-Identifier: Apache-2.0

//! A dyndns2 provider a test stands up in its own process: the server a
//! program that keeps a domain asks, over HTTPS on the loopback, as a
//! provider's `/nic/update` is asked (the dyndns2 update protocol, which
//! atomos-dyndns speaks).
//!
//! It answers `good` to every request and hands each request's target --
//! the path and the query, `/nic/update?hostname=...&myip=...` -- to the
//! test as it answers it; what the program makes of the other answers is
//! the program's own tests', over plain HTTP. It is served as the testkit
//! serves the scanners and the printer: on a port of the loopback's
//! own, bound to port 0 and read back (§5d rule 37), listening before
//! [`Provider::start`] returns -- no word to wait for -- and stopped when
//! it is dropped.
//!
//! Its TLS is a world of its own ([`Credentials`]): an authority made for
//! the provider alone and a certificate it issued for `127.0.0.1` as an
//! address, an `iPAddress` name, which a client asking `https://127.0.0.1`
//! matches (RFC 5280 section 4.2.1.6) -- a server certified by a host's
//! name would not be. The authority's certificate is the one root a
//! client of it is to trust: a program of atomos's is told it by the file
//! `SSL_CERT_FILE` names, which atomos-cryptography reads as the program
//! makes its client (`tls::trust`). The key stays in the test's memory.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{
    self, AlternativeName, ExtendedKeyUsage, Issuer, Request as Certifying, Role, Serial,
};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::{Error, Server};
use atomos_device_simulator::{Answer, DeviceServer, DeviceState, LOOPBACK, Manner, Request};
use atomos_secret::SecretString;

/// The address the provider is served at and certified for.
pub const ADDRESS: &str = "127.0.0.1";

/// How long before they are made the provider's certificates hold: a
/// client whose clock is a little behind the test's still takes them.
const BEFORE: Duration = Duration::from_hours(1);

/// How long after they are made they hold: longer than any test.
const AFTER: Duration = Duration::from_hours(24);

/// The provider's TLS: its authority's certificate, the certificate that
/// authority issued it for [`ADDRESS`], and that certificate's key, each
/// PEM. Each test's own, made when it is; the key is withheld from what
/// they print, as every secret of atomos's is.
#[derive(Debug)]
pub struct Credentials {
    authority: String,
    certificate: String,
    key: SecretString,
}

impl Credentials {
    /// Credentials of their own: an authority's key and the provider's,
    /// Ed25519, each drawn from the machine's randomness.
    ///
    /// # Errors
    ///
    /// [`Refused`] where OpenSSL would not make a key or a certificate.
    pub fn made() -> Result<Self, Refused> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let at = |moment: u64| i64::try_from(moment).unwrap_or(i64::MAX);
        let (from, until) = (
            at(now.saturating_sub(BEFORE.as_secs())),
            at(now.saturating_add(AFTER.as_secs())),
        );
        let authorising = Certifying {
            subject: Some("atomos test dyndns2 provider authority"),
            serial: Serial::Random,
            from,
            until,
            role: Role::Authority { path_length: 0 },
            usage: None,
            names: &[],
            permitted: None,
        };
        let named = [AlternativeName::Address(IpAddr::V4(Ipv4Addr::LOCALHOST))];
        let serving = Certifying {
            subject: Some("atomos test dyndns2 provider"),
            serial: Serial::Random,
            from,
            until,
            role: Role::Leaf,
            usage: Some(ExtendedKeyUsage::Server),
            names: &named,
            permitted: None,
        };
        let signer = PrivateKey::made(KeyKind::TestWorld)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "the test provider's authority, a test world's below the project's CA (decision 0346)"
        )]
        let authority =
            certificate::issue(&authorising, &signer.public()?, Issuer::Itself(&signer))?;
        let key = PrivateKey::made(KeyKind::TestWorld)?;
        let issuer = Issuer::Authority(&authority, &signer);
        #[expect(
            clippy::disallowed_methods,
            reason = "the test provider's server, certified for its loopback address, a test world's below the project's CA (decision 0346)"
        )]
        let certificate = certificate::issue(&serving, &key.public()?, issuer)?;
        Ok(Self {
            authority: authority.pem()?,
            certificate: certificate.pem()?,
            key: key.pem()?,
        })
    }

    /// The authority's certificate, PEM: the one root a client of the
    /// provider is to trust.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.authority
    }
}

/// A running provider, until it is dropped.
#[derive(Debug)]
pub struct Provider {
    served: DeviceServer<Heard>,
}

/// Whom each request's target is handed to.
struct Heard(Box<dyn Fn(&str) + Send>);

impl fmt::Debug for Heard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Heard").finish_non_exhaustive()
    }
}

impl Provider {
    /// The provider, served at [`ADDRESS`] on a port of its own under
    /// `credentials`, each request's target handed to `heard` as it is
    /// answered.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL would not serve the credentials.
    ///
    /// # Panics
    ///
    /// If no port of the loopback can be had.
    pub fn start(
        credentials: &Credentials,
        heard: impl Fn(&str) + Send + 'static,
    ) -> Result<Self, Error> {
        let tls = Server::presenting(
            credentials.certificate.as_bytes(),
            credentials.key.expose_secret().as_bytes(),
        )?;
        Ok(Self {
            served: DeviceServer::presenting(
                LOOPBACK,
                Heard(Box::new(heard)),
                tls,
                Manner::default(),
                answered,
            )
            .expect("a provider of the loopback"),
        })
    }

    /// Its port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.served.address().map_or(0, |address| address.port())
    }

    /// Its update's address, as a program is told it: HTTPS, [`ADDRESS`]
    /// and its port, `/nic/update`.
    #[must_use]
    pub fn update_url(&self) -> String {
        format!("https://{ADDRESS}:{}/nic/update", self.port())
    }

    /// Every request heard so far, in the order it was, each as its method
    /// and target.
    #[must_use]
    pub fn requests(&self) -> Vec<String> {
        self.served.requests()
    }
}

/// `request` answered as a provider answers an update it made: `good`.
/// Its target is handed on before the answer is sent, so that a test hears
/// it no later than the program can say what it made of the answer.
fn answered(held: &mut DeviceState<Heard>, request: &Request, _: u64) -> Answer {
    (held.state.0)(&request.path);
    Answer::document("text/plain", b"good\n".to_vec())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::sync::mpsc;

    use atomos_cryptography::tls::{Client, Uninterrupted};
    use atomos_secret::SecretString;

    use super::{ADDRESS, Credentials, Provider};
    use crate::timeout::Timeout;

    /// Credentials of the test's own.
    fn credentials() -> Credentials {
        Credentials::made().expect("the provider's credentials")
    }

    /// A provider under `credentials` that hands its targets to nobody.
    fn unheard(credentials: &Credentials) -> Provider {
        Provider::start(credentials, |_| ()).expect("a provider")
    }

    /// A handshake with `provider` by a client that trusts `authority`
    /// alone, asking for its address: the connection, or why there is none.
    fn handshake(
        provider: &Provider,
        authority: &str,
    ) -> Result<
        atomos_cryptography::tls::Stream<Uninterrupted<TcpStream>>,
        atomos_cryptography::tls::Error,
    > {
        let client = Client::trusting_only(authority.as_bytes()).expect("a client");
        let stream = TcpStream::connect((ADDRESS, provider.port())).expect("a connection");
        client.connect(
            ADDRESS,
            Uninterrupted::new(stream, Timeout::Answer.duration()),
        )
    }

    #[test]
    fn an_update_is_answered_good_and_handed_to_the_test_by_its_target() {
        let credentials = credentials();
        let (handed, targets) = mpsc::channel();
        let provider = Provider::start(&credentials, move |target| {
            handed.send(target.to_owned()).unwrap_or(());
        })
        .expect("a provider");
        let target = "/nic/update?hostname=office.example.com&myip=203.0.113.7";
        let mut stream = handshake(&provider, credentials.authority())
            .expect("a handshake with the provider, certified for its address");
        write!(
            stream,
            "GET {target} HTTP/1.1\r\nHost: {ADDRESS}\r\nConnection: close\r\n\r\n"
        )
        .expect("asked");
        // Read as a client reads it: its head, then as long a body as the
        // head says -- the device closes the connection without TLS's own
        // close, which a read to the end would take for a cut.
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).expect("its answer's head");
            head.push(byte[0]);
        }
        let head = String::from_utf8(head).expect("a head of text");
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .and_then(|length| length.parse().ok())
            .unwrap_or_else(|| panic!("no length in {head}"));
        let mut body = vec![0_u8; length];
        stream.read_exact(&mut body).expect("its answer's body");
        assert_eq!(body, b"good\n", "{head}");
        assert_eq!(
            targets
                .recv_timeout(Timeout::Answer.duration())
                .expect("the target handed on"),
            target
        );
        assert_eq!(provider.requests(), [format!("GET {target}")]);
    }

    #[test]
    fn its_update_s_address_names_the_loopback_s_address_and_its_own_port() {
        let provider = unheard(&credentials());
        assert_eq!(
            provider.update_url(),
            format!("https://127.0.0.1:{}/nic/update", provider.port())
        );
    }

    #[test]
    fn a_client_that_trusts_another_authority_completes_no_handshake() {
        let provider = unheard(&credentials());
        assert!(
            handshake(&provider, credentials().authority()).is_err(),
            "a provider is trusted by its own authority alone"
        );
    }

    #[test]
    fn a_key_that_is_not_its_certificate_s_serves_nothing() {
        let mut mismatched = credentials();
        mismatched.key = SecretString::from(credentials().key.expose_secret());
        assert!(Provider::start(&mismatched, |_| ()).is_err());
    }

    #[test]
    fn the_credentials_print_their_certificates_and_withhold_the_key() {
        let credentials = credentials();
        let said = format!("{credentials:?}");
        assert!(
            said.contains(&format!("{:?}", credentials.authority)),
            "{said}"
        );
        assert!(said.contains("key: SecretBox<str>(withheld)"), "{said}");
        let shown = format!("{:?}", unheard(&credentials));
        assert!(shown.contains("state: Heard { .. }"), "{shown}");
    }
}
