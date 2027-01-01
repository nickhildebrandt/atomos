// SPDX-License-Identifier: Apache-2.0

//! A TLS server as atomos's servers speak to the outside
//! ([`Peer::Visitor`], [`crate::policy::TLS_SERVING`]): what a test stands up for atomos's clients to
//! ask -- a publisher of feeds, a registry -- under a certificate of its
//! own, which the client is handed to trust ([`Client::trusting_only`]) and
//! nothing else trusts.
//!
//! The product's own server, a machine's receiver of pushed versions, is
//! [`super::Receiver`], made the same way ([`acceptor`]). A test that wants
//! a server takes it from here rather than from OpenSSL, so that its server
//! speaks what atomos's servers speak, and no crate but this one chooses its
//! versions, groups and suites (decision 0074).
//!
//! One that asks every client for a certificate an authority of the test's
//! issued, and refuses a client that shows none or another
//! ([`Server::presenting_and_asking`]), is what a client presenting a
//! [`super::Certified`] certificate is tried against.
//!
//! [`Client::trusting_only`]: super::Client::trusting_only

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::fmt;
use std::io::{Read, Write};
use std::sync::Arc;

use atomos_openssl::error::ErrorStack;
use atomos_openssl::pkey::{PKey, PKeyRef, Private};
use atomos_openssl::ssl::{
    Ssl, SslAcceptor, SslAcceptorBuilder, SslMethod, SslOptions, SslSessionCacheMode,
    SslVerifyMode, Unagreed, select_next_proto,
};
use atomos_openssl::x509::{X509, X509Ref};

use super::revocation::{self, Checked, Slot};
use super::{Error, Fingerprint, Stream, roots, spoken, unmade};
use crate::Refused;
use crate::certificate::{self, AlternativeName, Certificate, Issuer, Request, Role, Serial};
use crate::key::PrivateKey;
use crate::policy::Peer;
use crate::policy::keys::KeyKind;

/// How long a [`Server`]'s certificate is valid, in seconds from when it
/// is made: a day, which no test outlives.
const VALID: i64 = 24 * 60 * 60;

/// How long before it is made a [`Server`]'s certificate begins, in
/// seconds: a day. One that began the second it was made was found not
/// yet valid by a client whose clock read that second a moment behind
/// (2026-12-31, a floor run's feeds).
const BEGUN: i64 = 24 * 60 * 60;

/// A TLS server under a certificate of its own for one name, speaking as
/// atomos's servers speak to the outside ([`crate::policy::TLS_SERVING`]): TLS 1.3
/// alone, the highest post-quantum exchange and the middle one, under the
/// 256-bit suites. The
/// certificate's key is ECDSA P-384, and it signs itself with SHA-384: the
/// classical half of the standard's composite signature, which TLS's
/// certificates cannot carry yet.
pub struct Server {
    acceptor: SslAcceptor,
    /// Where it asks every client for a certificate, whether that chain is
    /// asked of a revocation source (decision 0415 item 5), as the
    /// product's servers' are: a test judges what ships. None for a server
    /// that asks no client: it has no chain to judge, so nothing to check
    /// -- not a check left out.
    asking: Option<Checked>,
    certificate: String,
    fingerprint: Fingerprint,
    /// The name its certificate is for, which a refusal names.
    site: Option<String>,
}

impl fmt::Debug for Server {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Server").finish_non_exhaustive()
    }
}

impl Server {
    /// A server for `name`, under a certificate its own key signs, valid
    /// from a day before now to a day after: one for a world a test stands
    /// up itself.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL would not make the key, the
    /// certificate or the server -- a `name` with a NUL in it, which no
    /// certificate can name, among them.
    pub fn self_certified(name: &str) -> Result<Self, Error> {
        Self::self_certified_speaking(name, None)
    }

    /// [`Server::self_certified`], agreeing `protocol` by ALPN (RFC 7301)
    /// with a client that offers it, and none with one that does not -- as
    /// an NTS key exchange's server agrees `ntske/1` ([`super::NTS_PROTOCOL`])
    /// with the time service's client, which a test stands up for it.
    ///
    /// # Errors
    ///
    /// As [`Server::self_certified`].
    pub fn self_certified_speaking(
        name: &str,
        protocol: Option<&'static [u8]>,
    ) -> Result<Self, Error> {
        let list = protocol.map(|protocol| super::alpn_list(&[protocol]));
        let list = list.transpose().map_err(|why| Error::Unmade { why })?;
        let key = PrivateKey::made(KeyKind::TestServer).map_err(|why| Error::Unmade { why })?;
        let certificate = certified(name, &key).map_err(|why| Error::Unmade { why })?;
        let made = (|| {
            let certificate = &certificate.x509;
            let mut acceptor = acceptor(certificate, &key.key, Peer::Visitor(None))?;
            if let Some(list) = list {
                acceptor.set_alpn_select_callback(move |_, offered| {
                    select_next_proto(&list, offered).ok_or(Unagreed::ALERT_FATAL)
                });
            }
            Ok(Self {
                acceptor: acceptor.build(),
                asking: None,
                certificate: String::from_utf8_lossy(&certificate.to_pem()?).into_owned(),
                fingerprint: Fingerprint::of(&certificate.public_key()?.public_key_to_der()?),
                site: site_of(certificate)?,
            })
        })();
        made.map_err(unmade)
    }

    /// A server showing `certificate` -- PEM, the server's own first and
    /// any of the chain above it after -- under `key`, PEM: one for a world
    /// a test made the certificate of, by an authority the client is told
    /// to trust. Whatever the key -- the test world's is Ed25519 -- what
    /// the server agrees is [`crate::policy::TLS_SERVING`]'s, as every server's to
    /// the outside is.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL read no certificate or key, the key
    /// is not the certificate's, or a DNS name of the certificate holds a
    /// NUL or a byte past 0x7F.
    pub fn presenting(certificate: &[u8], key: &[u8]) -> Result<Self, Error> {
        Self::presented(certificate, key, None)
    }

    /// [`Server::presenting`], asking every client for a certificate that
    /// chains to a root `client_roots` -- PEM -- holds, and to nothing
    /// else, and completing no handshake with a client that shows none or
    /// one no such root issued: one for a world a test stands up itself,
    /// whose clients present a certificate its authority issued
    /// ([`super::Client::trusting_only_presenting`]); the client's chain,
    /// once OpenSSL found it valid, asked as `checked` says. A server that
    /// asks no client ([`Server::presenting`]) takes no such parameter: it
    /// verifies no chain, so there is nothing to check.
    ///
    /// # Errors
    ///
    /// [`Error::Rootless`] where `client_roots` holds no certificate, and
    /// [`Error::Unmade`] as [`Server::presenting`], or where OpenSSL
    /// cannot read the roots.
    pub fn presenting_and_asking(
        certificate: &[u8],
        key: &[u8],
        client_roots: &[u8],
        checked: Checked,
    ) -> Result<Self, Error> {
        Self::presented(certificate, key, Some((client_roots, checked)))
    }

    /// [`Server::presenting`], asking every client for a certificate one
    /// of `asking`'s roots issued, checked as it says, where it is given
    /// them.
    fn presented(
        certificate: &[u8],
        key: &[u8],
        asking: Option<(&[u8], Checked)>,
    ) -> Result<Self, Error> {
        let (asking, checked) = match asking {
            Some((client_roots, checked)) => (Some(roots(client_roots)?), Some(checked)),
            None => (None, None),
        };
        let made = (|| {
            // The first certificate, read alone, so that text without one
            // is refused in OpenSSL's words; and every one after it.
            let own = X509::from_pem(certificate)?;
            let key = PKey::private_key_from_pem(key)?;
            let mut acceptor = acceptor(&own, &key, Peer::Visitor(None))?;
            for above in X509::stack_from_pem(certificate)?.into_iter().skip(1) {
                acceptor.add_extra_chain_cert(above)?;
            }
            if let Some(roots) = asking {
                // The roots alone checked against: the acceptor's own
                // store is not asked where this one is set.
                acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
                acceptor.set_verify_cert_store(roots)?;
            }
            Ok(Self {
                acceptor: acceptor.build(),
                asking: checked,
                certificate: String::from_utf8_lossy(&own.to_pem()?).into_owned(),
                fingerprint: Fingerprint::of(&own.public_key()?.public_key_to_der()?),
                site: site_of(&own)?,
            })
        })();
        made.map_err(unmade)
    }

    /// Its certificate, as PEM: the one root a client of it is to trust.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// The fingerprint of its key, as a [`super::Device`] client is told
    /// to take it by: a test's device a person would have confirmed.
    #[must_use]
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The handshake of a client over `stream`: the connection, or why
    /// there is none. How long each step may take is the stream's to say.
    /// A server that asks for a client's certificate and checks it asks
    /// the chain, once OpenSSL found it valid, of its revocation source:
    /// [`Error::Revoked`] where a certificate of it is revoked, and the
    /// verdict otherwise on the stream ([`Stream::revocation`]).
    ///
    /// # Errors
    ///
    /// [`Error::Unoffered`] where the client offered an older version or
    /// key exchange alone, [`Error::Unaccepted`] where the handshake failed
    /// otherwise: no suite of the server's, or no TLS.
    pub fn accept<S: Read + Write>(&self, stream: S) -> Result<Stream<S>, Error> {
        let failed = |error| {
            super::unaccepted(
                self.site.as_deref(),
                error,
                super::Asked::Fixed(super::NO_SITE_READ),
            )
        };
        let Some((checked, source)) = self
            .asking
            .as_ref()
            .and_then(|checked| Some((checked, checked.source()?)))
        else {
            return self
                .acceptor
                .accept(stream)
                .map(Stream::unjudged)
                .map_err(failed);
        };
        let mut ssl = Ssl::new(self.acceptor.context()).map_err(unmade)?;
        let slot = Slot::default();
        let (source, found) = (Arc::clone(source), Arc::clone(&slot));
        ssl.set_verify_callback(
            SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
            move |verified, context| revocation::verified(&*source, verified, context, &found),
        );
        match ssl.accept(stream) {
            Ok(ssl) => Ok(Stream::judged(ssl, &slot, checked)),
            Err(error) => {
                Err(revocation::refusal("a client", &slot).unwrap_or_else(|| failed(error)))
            }
        }
    }
}

/// OpenSSL's server as the profile of `peer` says one speaks -- its
/// version, its groups and its suites, each in the server's order --
/// showing `certificate` under `key`: Mozilla's modern profile only for
/// what the policy does not say, and every choice the policy makes said
/// over it. A [`Server`]'s, a [`super::Receiver`]'s, an
/// [`super::NtsServer`]'s and an [`super::nonblocking::Acceptor`]'s.
///
/// No session is resumed: no ticket is issued and none is cached. No
/// client of atomos's resumes one, a resumed session shows no certificate
/// again (which a [`super::Receiver`] admits by), and a ticket is sealed
/// under a key of the server's whose loss would let its holder resume the
/// sessions it sealed (decision 0261, as amended on 2026-12-26).
pub(super) fn acceptor(
    certificate: &X509Ref,
    key: &PKeyRef<Private>,
    peer: Peer,
) -> Result<SslAcceptorBuilder, atomos_openssl::error::ErrorStack> {
    let mut acceptor = speaking(certificate, peer)?;
    acceptor.set_private_key(key)?;
    acceptor.check_private_key()?;
    Ok(acceptor)
}

/// A server's settings as [`acceptor`] makes them, its certificate's key
/// `key`, which signs through its holder: a step of a handshake waits for
/// the holder in OpenSSL's asynchronous job, never blocking its thread.
pub(super) fn forwarding_acceptor(
    certificate: &X509Ref,
    key: &super::forwarding::ForwardingKey,
    peer: Peer,
) -> Result<SslAcceptorBuilder, atomos_openssl::error::ErrorStack> {
    let mut acceptor = speaking(certificate, peer)?;
    acceptor.set_forwarded_key(key.forwarded())?;
    acceptor.check_private_key()?;
    acceptor.set_asynchronous()?;
    Ok(acceptor)
}

/// A server's settings as atomos's servers speak to `peer`, showing
/// `certificate`, its key not yet set.
fn speaking(
    certificate: &X509Ref,
    peer: Peer,
) -> Result<SslAcceptorBuilder, atomos_openssl::error::ErrorStack> {
    let mut acceptor = SslAcceptor::mozilla_modern_v5(SslMethod::tls_server())?;
    spoken(&mut acceptor, peer.tls())?;
    acceptor.set_options(SslOptions::CIPHER_SERVER_PREFERENCE | SslOptions::NO_TICKET);
    acceptor.set_session_cache_mode(SslSessionCacheMode::OFF);
    acceptor.set_num_tickets(0)?;
    acceptor.set_certificate(certificate)?;
    Ok(acceptor)
}

/// The site `certificate` is for, as a refusal of its visitors names it:
/// its first DNS name, else none.
///
/// # Errors
///
/// As [`sites_of`].
pub(super) fn site_of(certificate: &X509Ref) -> Result<Option<String>, ErrorStack> {
    Ok(sites_of(certificate)?.into_iter().next())
}

/// The sites `certificate` is for: its DNS names, in lower case, in its
/// order -- each a site a visitor may ask for by name, whose declared
/// exception an [`super::NtsServer`] serves it by.
///
/// # Errors
///
/// The binding's refusal, by its words, where one of them holds a NUL or a
/// byte past 0x7F, which no `dNSName` does (RFC 5280, 4.2.1.6): a server
/// is not made under such a certificate, as [`Certificate::dns_names`]
/// hands out none of its names.
pub(super) fn sites_of(certificate: &X509Ref) -> Result<Vec<String>, ErrorStack> {
    Ok(certificate::dns_names_of(certificate)?
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect())
}

/// The test's server's certificate for `name`, signed by its own `key`:
/// `name` its subject's common name and its one DNS name, a leaf, valid
/// from [`BEGUN`] before now to [`VALID`] after it. A world's server, not
/// one of a project's: the one encoder makes it here, below `atomos-pki`'s
/// profiles, which this crate cannot reach (decision 0346).
pub(super) fn certified(name: &str, key: &PrivateKey) -> Result<Certificate, Refused> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    #[expect(
        clippy::disallowed_methods,
        reason = "the test world's TLS server, in the crate below atomos-pki's profiles (decision 0346)"
    )]
    certificate::issue(
        &Request {
            subject: Some(name),
            serial: Serial::Fixed(1),
            from: now.saturating_sub(BEGUN),
            until: now.saturating_add(VALID),
            role: Role::Leaf,
            usage: None,
            names: &[AlternativeName::Dns(name)],
            constraints: None,
            cross: None,
        },
        &key.public()?,
        Issuer::Itself(key),
    )
}

#[cfg(test)]
pub(in crate::tls) mod tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;

    use atomos_openssl::ssl::{
        SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion,
    };
    use atomos_testkit::timeout::Timeout;

    use super::super::{Certified, Client, Error, Uninterrupted, unmet};
    use super::Server;

    /// The next connection `listener` takes, each of its reads and writes
    /// bounded by [`Timeout::Answer`]: a test's own server taking its own
    /// client -- this module's, and every server of `crate::tls`'s tests
    /// that is not a file's own.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    pub(in crate::tls) fn accepted(listener: &TcpListener) -> Uninterrupted<TcpStream> {
        let (accepted, _) = listener.accept().expect("a connection");
        Uninterrupted::new(accepted, Timeout::Answer.duration())
    }

    /// `server` on a port of the loopback's, bound to port 0 and held by
    /// the listener (§5d rule 37), taking one connection: what it read up
    /// to the first line's end answered with `answer`, and closed as TLS
    /// closes one -- or why the handshake failed. The port and the thread.
    fn serving_once(
        server: Server,
        answer: &'static [u8],
    ) -> (u16, JoinHandle<Result<(), String>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            let mut tls = server
                .accept(accepted(&listener))
                .map_err(|error| atomos_error::said(&error))?;
            let mut asked = [0_u8; 64];
            let _ = tls.read(&mut asked);
            tls.write_all(answer)
                .map_err(|error| atomos_error::said(&error))?;
            tls.close();
            Ok(())
        });
        (port, serving)
    }

    /// `server` on a port of the loopback's, taking `connections`
    /// connections in turn, each answered as [`serving_once`] answers its
    /// one: the port, and whether each connection's handshake resumed a
    /// session.
    fn serving_resumed(server: Server, connections: usize) -> (u16, JoinHandle<Vec<bool>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            (0..connections)
                .map(|_| {
                    let mut tls = server.accept(accepted(&listener)).expect("a handshake");
                    let mut asked = [0_u8; 64];
                    let _ = tls.read(&mut asked);
                    tls.write_all(b"answered").expect("answered");
                    let resumed = tls.resumed();
                    tls.close();
                    resumed
                })
                .collect()
        });
        (port, serving)
    }

    /// OpenSSL's own client to `port`, told to keep the session it is given
    /// and, where it was given one, to offer it on a second connection:
    /// whether it was given one, and whether the second connection was
    /// resumed.
    fn offered_again(port: u16, session: &std::path::Path) -> (bool, bool) {
        let s_client = super::super::tests::s_client;
        assert!(!s_client(port, "-sess_out", session), "a first connection");
        let kept = session.exists();
        (kept, kept && s_client(port, "-sess_in", session))
    }

    /// Neither side of atomos's resumes a TLS session, so that a server
    /// cannot link a connection to an earlier one by the ticket it issued:
    /// a server of the policy's issues none, so that OpenSSL's own client,
    /// told to keep its session, is given none to offer again; and a [`Client`]
    /// offers none, even to a server that issues tickets and resumes the
    /// session a client offers -- OpenSSL's own `s_server`, which resumes
    /// `s_client`'s: the control.
    #[test]
    fn neither_a_server_nor_a_client_of_atomos_s_resumes_a_session() {
        let directory = super::super::tests::directory("resumed");
        let at = directory.path();
        let (port, serving) =
            serving_resumed(Server::self_certified("localhost").expect("a server"), 1);
        assert_eq!(offered_again(port, &at.join("policy.pem")), (false, false));
        assert_eq!(serving.join().expect("the server's thread"), [false]);
        super::super::tests::certificates(at, "localhost");
        // OpenSSL's server told the groups a server of atomos's serves:
        // its defaults lack the highest level, which the client trusting
        // one root alone asks for, as atomos's machines ask each other.
        let control =
            super::super::tests::Server::start(at, &["-groups", crate::policy::TLS_SERVING.groups]);
        assert_eq!(
            offered_again(control.port(), &at.join("control.pem")),
            (true, true)
        );
        let client = Client::trusting_only(
            &std::fs::read(at.join("root.crt")).expect("the control's root"),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        for _ in 0..2 {
            let mut stream = client
                .connect("localhost", connected(control.port()))
                .expect("a connection");
            stream.write_all(b"GET / HTTP/1.0\r\n\r\n").expect("asked");
            let mut answer = Vec::new();
            stream.read_to_end(&mut answer).expect("answered");
            assert!(answer.starts_with(b"HTTP/1.0 200 ok"));
            assert!(!stream.resumed());
        }
    }

    /// A connection to the loopback's `port`, given its time a step.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// OpenSSL's command-line client to the loopback's `port`, as
    /// `localhost`, with what `more` tells it, told to say every message
    /// it reads and writes (`-msg`) and to read the connection to the
    /// server's close after asking for a page: what it said.
    fn said_by_openssl(port: u16, more: &[&str]) -> String {
        let connect = format!("127.0.0.1:{port}");
        let ran = atomos_testkit::run::Run::new("openssl")
            .args([
                "s_client",
                "-connect",
                &connect,
                "-servername",
                "localhost",
                "-msg",
            ])
            .args(["-ign_eof"])
            .args(more)
            .stdin(b"GET / HTTP/1.0\r\n\r\n".to_vec())
            .timeout(Timeout::Answer)
            .output()
            .expect("openssl's client ran");
        String::from_utf8_lossy(&ran.stdout).into_owned()
    }

    /// No session ticket is issued: OpenSSL's command-line client, told to
    /// say every message it reads, reads the connection to the server's
    /// close and finds the handshake finished, the answer, and no
    /// `NewSessionTicket` (which, issued, comes right after the handshake).
    #[test]
    fn a_server_issues_no_session_ticket() {
        let (port, serving) = serving_once(
            Server::self_certified("localhost").expect("a server"),
            b"ok",
        );
        let said = said_by_openssl(port, &[]);
        serving
            .join()
            .expect("the server's thread")
            .expect("served");
        assert!(said.contains("Finished") && said.contains("ok"), "{said}");
        assert!(!said.contains("NewSessionTicket"), "{said}");
    }

    /// The handshake messages OpenSSL's client said it sent (`>>>`) or
    /// read (`<<<`), by their names, as `-msg` writes them.
    fn messages<'a>(said: &'a str, direction: &str) -> Vec<&'a str> {
        said.lines()
            .filter_map(|line| line.strip_prefix(direction))
            .filter(|line| line.contains(", Handshake ["))
            .filter_map(|line| line.rsplit_once("], ").map(|(_, name)| name))
            .collect()
    }

    /// Verifies: a server of the policy's that asks for a client's
    /// certificate is sent it whole, never compressed (RFC 8879; decision
    /// 0261, item 5, amended 2026-12-26), so that nothing a client sends is
    /// inflated before it is authenticated; and its own certificate goes
    /// out whole. Technique: OpenSSL's own client, whose libssl compresses
    /// with zlib and zstd, presenting a certificate the server's root
    /// issued and told to say every message; the control, `openssl s_server
    /// -verify 1`, whose request offers compression, and to which the same
    /// client sends its certificate compressed. Oracle: RFC 8879 section 3
    /// -- a client compresses its certificate only where the server's
    /// `CertificateRequest` offered it.
    #[test]
    fn a_server_of_the_policy_s_is_sent_a_client_s_certificate_whole() {
        let directory = super::super::tests::directory("compressed");
        let at = directory.path();
        let (root, root_key) = authority("the client's root");
        let (own, key) = ed25519_certified("shipper.test", Some((&root, &root_key)), false);
        std::fs::write(at.join("client.crt"), pem(&[&own])).expect("written");
        std::fs::write(
            at.join("client.key"),
            key.private_key_to_pem_pkcs8().expect("PEM").expose_secret(),
        )
        .expect("written");
        let certificate = at.join("client.crt");
        let key = at.join("client.key");
        let presenting = [
            "-cert",
            certificate.to_str().expect("a path"),
            "-key",
            key.to_str().expect("a path"),
        ];
        let (server, _) = asking(&pem(&[&root]));
        let (port, serving) = serving_once(server, b"ok");
        let said = said_by_openssl(port, &presenting);
        serving
            .join()
            .expect("the server's thread")
            .expect("served");
        let read = messages(&said, "<<< ");
        assert!(read.contains(&"CertificateRequest"), "{said}");
        assert!(read.contains(&"Certificate"), "{said}");
        assert_eq!(
            messages(&said, ">>> ")
                .into_iter()
                .filter(|name| name.contains("Certificate"))
                .collect::<Vec<_>>(),
            ["Certificate", "CertificateVerify"],
            "{said}"
        );
        assert!(!said.contains("CompressedCertificate"), "{said}");
        super::super::tests::certificates(at, "localhost");
        let control = super::super::tests::Server::start(at, &["-verify", "1"]);
        let said = said_by_openssl(control.port(), &presenting);
        assert!(
            messages(&said, ">>> ").contains(&"CompressedCertificate"),
            "the control: {said}"
        );
    }

    /// OpenSSL's own client, `configure`d, asking a [`Server`]: the group
    /// its hello agreed and the suite, or why the client was refused -- and
    /// the server's word on it.
    fn asked_by_openssl(
        configure: impl FnOnce(&mut SslConnectorBuilder),
    ) -> (Result<(String, String), String>, Result<(), String>) {
        let (port, serving) = serving_once(
            Server::self_certified("localhost").expect("a server"),
            b"ok",
        );
        let mut builder = SslConnector::builder(SslMethod::tls_client()).expect("a client");
        builder.set_verify(SslVerifyMode::NONE);
        configure(&mut builder);
        let client = builder
            .build()
            .connect("localhost", connected(port))
            .map_err(unmet)
            .and_then(|mut tls| {
                tls.write_all(b"?\n")
                    .map_err(|error| atomos_error::said(&error))?;
                let mut answer = Vec::new();
                tls.read_to_end(&mut answer)
                    .map_err(|error| atomos_error::said(&error))?;
                assert_eq!(answer, b"ok");
                let suite = tls
                    .ssl()
                    .current_cipher()
                    .map(|cipher| cipher.name().to_owned());
                let group = tls.ssl().group_name().map(str::to_owned);
                Ok((group.unwrap_or_default(), suite.unwrap_or_default()))
            });
        (client, serving.join().expect("the server's thread"))
    }

    #[test]
    fn the_server_agrees_tls_1_3_in_a_hybrid_group_under_a_256_bit_suite_and_nothing_less() {
        // OpenSSL's own defaults: the hybrid it shares a key for first.
        let (client, server) = asked_by_openssl(|_| {});
        assert_eq!(
            client,
            Ok((
                "X25519MLKEM768".to_owned(),
                "TLS_AES_256_GCM_SHA384".to_owned()
            ))
        );
        assert_eq!(server, Ok(()));
        // The highest level asked for, whether its share or the middle
        // level's comes first, or listed after a classical share: the
        // highest, at the cost of a retry in the last.
        for groups in [
            "*X25519MLKEM768:*SecP384r1MLKEM1024",
            "*SecP384r1MLKEM1024:*X25519MLKEM768",
            "X25519:SecP384r1MLKEM1024",
        ] {
            let (client, _) = asked_by_openssl(|builder| {
                builder.set_groups_list(groups).expect("groups");
            });
            assert_eq!(
                client.expect("answered").0,
                "SecP384r1MLKEM1024",
                "{groups}"
            );
        }
        // The middle level's share sent, the highest listed without one --
        // atomos's own clients' offer to the world's servers: the middle
        // level, the visitor never sent back for another (D-20261227-1555-8).
        let (client, _) = asked_by_openssl(|builder| {
            builder
                .set_groups_list(crate::policy::TLS_FOREIGN.groups)
                .expect("groups");
        });
        assert_eq!(client.expect("answered").0, "X25519MLKEM768");
        // Every suite offered, AES-128 first: the server's first.
        let (client, _) = asked_by_openssl(|builder| {
            builder
                .set_ciphersuites(
                    "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384",
                )
                .expect("suites");
        });
        assert_eq!(client.expect("answered").1, "TLS_AES_256_GCM_SHA384");
        // A classical group alone, TLS 1.2, or a 128-bit suite alone: no
        // connection, and the server says why -- the first two naming its
        // site, and that this server reads no declared exception for it.
        let classical = |builder: &mut SslConnectorBuilder| {
            builder.set_groups_list("X25519:secp384r1").expect("groups");
        };
        let old = |builder: &mut SslConnectorBuilder| {
            builder
                .set_max_proto_version(Some(SslVersion::TLS1_2))
                .expect("TLS 1.2");
        };
        let weak = |builder: &mut SslConnectorBuilder| {
            builder
                .set_ciphersuites("TLS_AES_128_GCM_SHA256")
                .expect("suites");
        };
        for (configure, what, said) in [
            (
                &classical as &dyn Fn(&mut SslConnectorBuilder),
                "classical",
                "TLS with a visitor of localhost: it offered none of the key exchanges served",
            ),
            (
                &old,
                "TLS 1.2",
                "TLS with a visitor of localhost: it speaks TLS 1.2 or older alone",
            ),
            (&weak, "AES-128", "TLS with a client: "),
        ] {
            let (client, server) = asked_by_openssl(configure);
            assert!(client.is_err(), "{what}: {client:?}");
            let why = server.expect_err("refused");
            assert!(why.starts_with(said), "{what}: {why}");
            assert!(!why.contains("cryptographic_exceptions"), "{what}: {why}");
            assert_eq!(
                why.ends_with(super::super::NO_SITE_READ),
                what != "AES-128",
                "{what}: {why}"
            );
        }
    }

    #[test]
    fn a_client_of_atomos_s_trusting_its_certificate_is_answered_and_told_where_it_ends() {
        let server = Server::self_certified("localhost").expect("a server");
        assert_eq!(format!("{server:?}"), "Server { .. }");
        let pem = server.certificate().to_owned();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"), "{pem}");
        let certificate = atomos_openssl::x509::X509::from_pem(pem.as_bytes()).expect("PEM");
        assert_eq!(
            certificate.signature_algorithm().object().nid(),
            atomos_openssl::nid::Nid::ECDSA_WITH_SHA384
        );
        let (port, serving) = serving_once(server, b"answered");
        let client = Client::trusting_only(
            pem.as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let mut stream = client
            .connect("localhost", connected(port))
            .expect("a connection");
        stream.write_all(b"asked\n").expect("asked");
        let mut answer = Vec::new();
        // Its close_notify: the end told from a connection cut short, which
        // OpenSSL reads as an error.
        stream
            .read_to_end(&mut answer)
            .expect("closed as TLS closes");
        assert_eq!(answer, b"answered");
        serving
            .join()
            .expect("the server's thread")
            .expect("serving");
        // Asked for another name than its certificate's, or by a client
        // that trusts another root: refused by the client.
        let other = Server::self_certified("localhost").expect("a server");
        for (name, trusted) in [
            ("elsewhere.test", pem.as_str()),
            ("localhost", other.certificate()),
        ] {
            let (port, serving) =
                serving_once(Server::self_certified("localhost").expect("a server"), b"");
            let client = Client::trusting_only(
                trusted.as_bytes(),
                crate::tls::revocation::Authority::Project,
                crate::tls::revocation::tests::unchecked(),
            )
            .expect("a client");
            let refused = client
                .connect(name, connected(port))
                .expect_err("refused")
                .to_string();
            assert!(
                refused.contains("certificate verify failed"),
                "{name}: {refused}"
            );
            assert!(serving.join().expect("the server's thread").is_err());
        }
    }

    /// An Ed25519 certificate for `name` -- an authority's where
    /// `authority`, else one for the DNS name `name` -- signed by `issuer`'s
    /// key, or its own: the certificate and its key.
    fn ed25519_certified(
        name: &str,
        issuer: Option<(
            &atomos_openssl::x509::X509,
            &atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        )>,
        authority: bool,
    ) -> (
        atomos_openssl::x509::X509,
        atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
    ) {
        use atomos_openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
        let key = atomos_openssl::pkey::PKey::generate_ed25519().expect("a key");
        let mut subject = atomos_openssl::x509::X509NameBuilder::new().expect("a name");
        subject
            .append_entry_by_nid(atomos_openssl::nid::Nid::COMMONNAME, name)
            .expect("its name");
        let subject = subject.build().expect("the name");
        let mut builder = atomos_openssl::x509::X509::builder().expect("a certificate");
        builder.set_version(2).expect("version 3");
        builder.set_subject_name(&subject).expect("subject");
        builder
            .set_issuer_name(issuer.map_or(&subject, |(above, _)| above.subject_name()))
            .expect("issuer");
        builder.set_pubkey(&key).expect("its key");
        builder
            .set_not_before(&atomos_openssl::asn1::Asn1Time::days_from_now(0).expect("now"))
            .expect("from");
        builder
            .set_not_after(&atomos_openssl::asn1::Asn1Time::days_from_now(1).expect("a day"))
            .expect("to");
        if authority {
            builder
                .append_extension(BasicConstraints::new().critical().ca().build().expect("CA"))
                .expect("an authority");
        } else {
            let names = SubjectAlternativeName::new()
                .dns(name)
                .build()
                .expect("its name");
            builder.append_extension(names).expect("named");
        }
        let signer = issuer.map_or(&key, |(_, signer)| signer);
        builder
            .sign(signer, atomos_openssl::hash::MessageDigest::null())
            .expect("signed");
        (builder.build(), key)
    }

    #[test]
    fn a_server_presenting_a_certificate_it_was_handed_is_trusted_by_its_authority_alone() {
        // As the test world's resolvers serve: a certificate an authority
        // the client is told to trust signs, Ed25519 both, the authority
        // after it in the chain the server shows.
        let (authority, signer) = ed25519_certified("the world's authority", None, true);
        let (own, key) = ed25519_certified("dns.test.example", Some((&authority, &signer)), false);
        let chain = [own.to_pem().expect("PEM"), authority.to_pem().expect("PEM")].concat();
        let key_pem = key
            .private_key_to_pem_pkcs8()
            .expect("PEM")
            .expose_secret()
            .to_vec();
        let server = Server::presenting(&chain, &key_pem).expect("a server");
        assert_eq!(
            server.certificate().as_bytes(),
            own.to_pem().expect("PEM"),
            "its own certificate, not the authority's"
        );
        let (port, serving) = serving_once(server, b"answered");
        let authority_pem = authority.to_pem().expect("PEM");
        let client = Client::trusting_only(
            &authority_pem,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let mut stream = client
            .connect("dns.test.example", connected(port))
            .expect("a connection");
        stream.write_all(b"asked\n").expect("asked");
        let mut answer = Vec::new();
        stream
            .read_to_end(&mut answer)
            .expect("closed as TLS closes");
        assert_eq!(answer, b"answered");
        serving
            .join()
            .expect("the server's thread")
            .expect("serving");
        // Asked for another name, by the same client: refused.
        let (port, serving) =
            serving_once(Server::presenting(&chain, &key_pem).expect("a server"), b"");
        let refused = client
            .connect("dns.other.example", connected(port))
            .expect_err("refused")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
        assert!(serving.join().expect("the server's thread").is_err());
        // No certificate, or a key that is not the certificate's: no server.
        let (_, stranger) = ed25519_certified("a stranger", None, true);
        let stranger = stranger
            .private_key_to_pem_pkcs8()
            .expect("PEM")
            .expose_secret()
            .to_vec();
        for (certificate, key) in [(&b""[..], &key_pem[..]), (&chain[..], &stranger[..])] {
            let refused = Server::presenting(certificate, key)
                .map(|_| ())
                .expect_err("refused");
            assert!(
                matches!(refused, Error::Unmade { .. }),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    #[test]
    fn a_name_no_certificate_can_hold_makes_no_server() {
        // A common name is 64 characters at the most (RFC 5280's
        // ub-common-name).
        let refused = Server::self_certified(&"a".repeat(65))
            .map(|_| ())
            .expect_err("refused");
        assert!(
            matches!(refused, Error::Unmade { .. }),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// An authority's certificate named `name`, signed by its own key, and
    /// the key.
    fn authority(
        name: &str,
    ) -> (
        atomos_openssl::x509::X509,
        atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
    ) {
        ed25519_certified(name, None, true)
    }

    /// PEM of each of `certificates`, one after the other.
    fn pem(certificates: &[&atomos_openssl::x509::X509]) -> Vec<u8> {
        certificates
            .iter()
            .flat_map(|certificate| certificate.to_pem().expect("PEM"))
            .collect()
    }

    /// A server for `localhost`, certified by an authority of its own,
    /// asking every client for a certificate `client_roots` issued: the
    /// server and its authority's certificate, PEM.
    fn asking(client_roots: &[u8]) -> (Server, Vec<u8>) {
        let (server_authority, signer) = authority("the server's authority");
        let (own, key) = ed25519_certified("localhost", Some((&server_authority, &signer)), false);
        let server = Server::presenting_and_asking(
            &pem(&[&own]),
            key.private_key_to_pem_pkcs8().expect("PEM").expose_secret(),
            client_roots,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a server");
        (server, pem(&[&server_authority]))
    }

    /// What `client` hears from `server` once it asked: the answer, or why
    /// there is none -- and the server's word on it.
    fn asked_by(server: Server, client: &Client) -> (Result<Vec<u8>, String>, Result<(), String>) {
        let (port, serving) = serving_once(server, b"answered");
        let answer = client
            .connect("localhost", connected(port))
            .map_err(|error| atomos_error::said(&error))
            .and_then(|mut stream| {
                // TLS 1.3: the client's handshake ends before the server
                // judged its certificate, and a refusal is met by what it
                // writes or reads next.
                stream
                    .write_all(b"asked\n")
                    .map_err(|error| atomos_error::said(&error))?;
                let mut answer = Vec::new();
                stream
                    .read_to_end(&mut answer)
                    .map_err(|error| atomos_error::said(&error))?;
                Ok(answer)
            });
        (answer, serving.join().expect("the server's thread"))
    }

    /// The client `name`'s certificate, which `issuer` issues, and the
    /// chain `above` it, read as a client presents them.
    fn presented(
        name: &str,
        issuer: (
            &atomos_openssl::x509::X509,
            &atomos_openssl::pkey::PKey<atomos_openssl::pkey::Private>,
        ),
        above: &[&atomos_openssl::x509::X509],
    ) -> Certified {
        let (own, key) = ed25519_certified(name, Some(issuer), false);
        let chain = [pem(&[&own]), pem(above)].concat();
        let key =
            atomos_secret::bytes(key.private_key_to_pem_pkcs8().expect("PEM").expose_secret());
        Certified::read(&chain, &key).expect("read")
    }

    #[test]
    fn a_client_presenting_a_certificate_its_roots_issued_is_admitted_by_its_chain() {
        // The client's root issues an intermediate, which issues the
        // client's certificate: the server trusts the root alone, and the
        // intermediate is presented in the chain.
        let (root, root_key) = authority("the client's root");
        let (intermediate, intermediate_key) =
            ed25519_certified("an intermediate", Some((&root, &root_key)), true);
        let certified = presented(
            "shipper.test",
            (&intermediate, &intermediate_key),
            &[&intermediate],
        );
        let (server, server_root) = asking(&pem(&[&root]));
        let client = Client::trusting_only_presenting(
            &server_root,
            &certified,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, server_said) = asked_by(server, &client);
        assert_eq!(answer.as_deref(), Ok(&b"answered"[..]), "{server_said:?}");
        assert_eq!(server_said, Ok(()));
        // The same, by a client of an outside authority -- the telemetry
        // receiver outside the project's domain (decision 0122) -- which
        // asks as every foreign server is asked.
        let (server, server_root) = asking(&pem(&[&root]));
        let client = Client::trusting_authority_presenting(
            &server_root,
            &certified,
            &crate::tls::Exceptions::none(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, server_said) = asked_by(server, &client);
        assert_eq!(answer.as_deref(), Ok(&b"answered"[..]), "{server_said:?}");
        assert_eq!(server_said, Ok(()));
        // The client's certificate without the intermediate: nothing the
        // server trusts issued it.
        let alone = presented("shipper.test", (&intermediate, &intermediate_key), &[]);
        let (server, server_root) = asking(&pem(&[&root]));
        let client = Client::trusting_only_presenting(
            &server_root,
            &alone,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, server_said) = asked_by(server, &client);
        assert!(answer.is_err(), "{answer:?}");
        assert_eq!(
            server_said,
            Err(
                "TLS with a client: certificate verify failed: unable to get local issuer \
                 certificate"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_client_presenting_no_certificate_is_refused_at_the_handshake() {
        let (root, _) = authority("the client's root");
        let (server, server_root) = asking(&pem(&[&root]));
        let client = Client::trusting_only(
            &server_root,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, server_said) = asked_by(server, &client);
        // Its alert, or the connection closed under the client's request,
        // whichever the client meets first: the refusal is the server's to
        // say.
        assert!(answer.is_err(), "{answer:?}");
        let why = server_said.expect_err("refused");
        assert!(
            why.starts_with("TLS with a client: ")
                && why.contains("peer did not return a certificate"),
            "{why}"
        );
    }

    #[test]
    fn a_client_presenting_a_certificate_of_another_root_is_refused_at_the_handshake() {
        let (root, _) = authority("the client's root");
        let (other, other_key) = authority("another root");
        let certified = presented("shipper.test", (&other, &other_key), &[]);
        let (server, server_root) = asking(&pem(&[&root]));
        let client = Client::trusting_only_presenting(
            &server_root,
            &certified,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, server_said) = asked_by(server, &client);
        assert!(answer.is_err(), "{answer:?}");
        let why = server_said.expect_err("refused");
        assert!(
            why.starts_with("TLS with a client: certificate verify failed: "),
            "{why}"
        );
        // A client presenting it that trusts another root than the
        // server's: it refuses the server before anything is presented.
        let (server, _) = asking(&pem(&[&root]));
        let client = Client::trusting_only_presenting(
            &pem(&[&other]),
            &certified,
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (answer, _) = asked_by(server, &client);
        let why = answer.expect_err("refused");
        assert!(
            why.starts_with("TLS with localhost: certificate verify failed"),
            "{why}"
        );
    }

    #[test]
    fn a_server_asking_for_certificates_of_no_root_is_not_made() {
        let (server_root, signer) = authority("the server's authority");
        let (own, key) = ed25519_certified("localhost", Some((&server_root, &signer)), false);
        let (own, key) = (
            pem(&[&own]),
            key.private_key_to_pem_pkcs8()
                .expect("PEM")
                .expose_secret()
                .to_vec(),
        );
        let refused = Server::presenting_and_asking(
            &own,
            &key,
            b"",
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(refused, Error::Rootless), "{refused:?}");
        let refused = Server::presenting_and_asking(
            &own,
            &key,
            b"-----BEGIN CERTIFICATE-----\nAAAA\n",
            crate::tls::revocation::tests::unchecked(),
        )
        .map(|_| ())
        .expect_err("refused");
        assert!(matches!(refused, Error::Unmade { .. }), "{refused:?}");
    }

    #[test]
    fn a_server_speaking_a_protocol_agrees_it_with_a_client_that_offers_it() {
        let server = Server::self_certified_speaking("localhost", Some(super::super::NTS_PROTOCOL))
            .expect("a server");
        let client = super::super::NtsClient::trusting_only(
            server.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (port, serving) = serving_once(server, b"ok");
        let dates = super::super::Dates {
            floor: 0,
            unsynchronised: false,
        };
        let (mut tls, validity) = client
            .connect("localhost", connected(port), dates)
            .expect("agreed");
        assert_eq!(validity, super::super::Validity::Current);
        assert_eq!(tls.protocol(), Some(super::super::NTS_PROTOCOL));
        tls.write_all(b"?\n").expect("asked");
        let mut answer = Vec::new();
        tls.read_to_end(&mut answer).expect("answered");
        assert_eq!(answer, b"ok");
        assert_eq!(serving.join().expect("served"), Ok(()));
        // A name ALPN's list cannot carry is refused before OpenSSL is asked.
        for unnamed in [&b""[..], &[b'x'; 256]] {
            let refused = Server::self_certified_speaking("localhost", Some(unnamed));
            assert!(matches!(refused, Err(Error::Unmade { .. })), "{refused:?}");
        }
    }

    #[test]
    fn a_server_speaking_a_protocol_agrees_none_with_a_client_that_offers_none() {
        let server =
            Server::self_certified_speaking("localhost", Some(b"ntske/1")).expect("a server");
        let client = Client::trusting_only(
            server.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .expect("a client");
        let (port, serving) = serving_once(server, b"ok");
        let mut tls = client
            .connect("localhost", connected(port))
            .expect("connected");
        assert_eq!(tls.protocol(), None);
        tls.write_all(b"?\n").expect("asked");
        let mut answer = Vec::new();
        tls.read_to_end(&mut answer).expect("answered");
        assert_eq!(answer, b"ok");
        assert_eq!(serving.join().expect("served"), Ok(()));
    }

    // Requirement: item 3 of the brief httpsclient -- a client offers the
    // protocols it is made offering by ALPN, and the one the server agreed
    // is its stream's; a name ALPN's list cannot carry is refused before
    // OpenSSL is asked. Technique: a server speaking `http/1.1` asked by a
    // client offering it first; boundary values of a name's length.
    // Oracle: RFC 7301 section 3.1, the stream's own word.
    #[test]
    fn a_client_offering_a_protocol_the_server_speaks_has_it_agreed() {
        let server =
            Server::self_certified_speaking("localhost", Some(b"http/1.1")).expect("a server");
        let client = Client::trusting_only(
            server.certificate().as_bytes(),
            crate::tls::revocation::Authority::Project,
            crate::tls::revocation::tests::unchecked(),
        )
        .and_then(|client| client.offering(&[b"h2", b"http/1.1"]))
        .expect("a client");
        let (port, serving) = serving_once(server, b"ok");
        let mut tls = client
            .connect("localhost", connected(port))
            .expect("agreed");
        assert_eq!(tls.protocol(), Some(&b"http/1.1"[..]));
        tls.write_all(b"?\n").expect("asked");
        let mut answer = Vec::new();
        tls.read_to_end(&mut answer).expect("answered");
        assert_eq!(answer, b"ok");
        assert_eq!(serving.join().expect("served"), Ok(()));
        for unnamed in [&b""[..], &[b'x'; 256]] {
            let made = Client::machine(crate::tls::revocation::tests::unchecked())
                .and_then(|client| client.offering(&[unnamed]))
                .map(|_| ());
            assert!(matches!(made, Err(Error::Unmade { .. })), "{made:?}");
        }
        let longest = [b'x'; 255];
        assert!(
            Client::machine(crate::tls::revocation::tests::unchecked())
                .and_then(|client| client.offering(&[&longest]))
                .is_ok()
        );
    }

    /// Verifies: REQ-CRYPTO-291. Technique: fault injection of a DNS name
    /// holding a NUL, and one holding a byte past 0x7F, in the server's own
    /// certificate -- made by the `openssl` command, as atomos writes no
    /// such name. Oracle: specification (RFC 5280, 4.2.1.6: a `dNSName` is
    /// an `IA5String`) -- no server is made under it, a blocking one, one
    /// of many connections or a time server's key exchange, each refused
    /// by the name's words, where the same certificate naming text is
    /// served.
    #[test]
    fn no_server_is_made_under_a_dns_name_no_ia5_string_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path();
        let made = |names: &str| {
            crate::key::tests::openssl(
                path,
                &[
                    "req",
                    "-x509",
                    "-nodes",
                    "-newkey",
                    "ec",
                    "-pkeyopt",
                    "ec_paramgen_curve:P-384",
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                    "-subj",
                    "/CN=site.test",
                    "-days",
                    "1",
                    "-addext",
                    &format!("subjectAltName=DER:{names}"),
                ],
            );
            (
                std::fs::read(path.join("cert.pem")).expect("the certificate"),
                std::fs::read(path.join("key.pem")).expect("the key"),
            )
        };
        // Each server's refusal where it is not made: whether it is the
        // server's unmade, and what it says.
        let servers = |certificate: &[u8], key: &[u8]| {
            use super::super::nonblocking;
            [
                Server::presenting(certificate, key)
                    .map(|_| ())
                    .map_err(|why| {
                        (
                            matches!(why, Error::Unmade { .. }),
                            atomos_error::said(&why),
                        )
                    }),
                nonblocking::Acceptor::presenting(certificate, key, &[])
                    .map(|_| ())
                    .map_err(|why| {
                        let unmade = matches!(why, nonblocking::Error::Unmade { .. });
                        (unmade, atomos_error::said(&why))
                    }),
                super::super::NtsServer::presenting(certificate, key)
                    .map(|_| ())
                    .map_err(|why| {
                        (
                            matches!(why, Error::Unmade { .. }),
                            atomos_error::said(&why),
                        )
                    }),
            ]
        };
        // `site.test` beside `a\0b.test`, then beside `caf\xc3\xa9.test`,
        // each a `subjectAltName` written as DER.
        for names in [
            "30158209736974652E7465737482086100622E74657374",
            "30178209736974652E74657374820A636166C3A92E74657374",
        ] {
            let (certificate, key) = made(names);
            for server in servers(&certificate, &key) {
                let (unmade, said) = server.expect_err("refused");
                assert!(
                    unmade && said.contains("a DNS name holding a NUL or a byte past 0x7F"),
                    "{names}: {said}"
                );
            }
        }
        let (certificate, key) = made("300B8209736974652E74657374");
        for server in servers(&certificate, &key) {
            server.expect("served");
        }
    }
}
