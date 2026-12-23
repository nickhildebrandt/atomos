// SPDX-License-Identifier: Apache-2.0

//! The TLS checker's handshake (Q-249): a handshake offered on terms of the
//! caller's -- the protocol versions, the TLS 1.3 suites, the groups, the
//! roots, the name and the protocols asked for by ALPN -- and what was met:
//! the version, the suite, the group and the protocol agreed, the chain the server showed, as facts about each of its
//! certificates, and whether it verified. The basics a TLS checker is built
//! on; what counts as safe is the checker's to say, not this module's.
//!
//! The one place atomos offers what its policy refuses, OpenSSL's security
//! level at nought, so that a server can be asked whether it still takes
//! what is weak: an audit, never a connection anything is sent over but
//! the question. It is compiled only with this crate's feature `audit`,
//! which the test daemon alone enables -- the `contract` stage holds that no
//! other member enables it or names this module -- so that nothing that
//! ships for a connection can name it (decision 0074; the standard's
//! section 5.1: "a type production code cannot name"). It lives here
//! rather than in the test daemon because OpenSSL is linked by this crate
//! alone, and none of OpenSSL's types leaves it: versions are this
//! module's own [`Version`], a certificate met is the facts [`Shown`]
//! says of it, a refusal is OpenSSL's words.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;

use atomos_openssl::asn1::{Asn1Time, Asn1TimeRef};
use atomos_openssl::nid::Nid;
use atomos_openssl::pkey::Id;
use atomos_openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode, SslVersion};
use atomos_openssl::x509::{X509, X509Ref};

use super::{GROUPS, Uninterrupted, hello};
use crate::Refused;

/// Why there was no handshake, or no answer over one.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// OpenSSL's client would not take what is offered.
    #[error("OpenSSL's client: {why}")]
    Unoffered {
        /// What OpenSSL said.
        why: Refused,
    },
    /// The handshake could not be begun: a name no hello can carry, among
    /// what OpenSSL refuses.
    #[error("no handshake: {why}")]
    Unbegun {
        /// What OpenSSL said.
        why: Refused,
    },
    /// The server refused the handshake, or broke it off.
    #[error("no handshake: {why}")]
    Unmet {
        /// What OpenSSL said.
        why: String,
    },
    /// The request could not be written.
    #[error("asking for /: {why}")]
    Unasked {
        /// What the system said.
        why: std::io::Error,
    },
    /// The answer could not be read.
    #[error("reading the answer to /: {why}")]
    Unanswered {
        /// What the system said.
        why: std::io::Error,
    },
}

/// A version of TLS a handshake may offer: the four the checker asks a
/// server about. SSL 3 and 2 are not among them: Debian's OpenSSL cannot
/// offer them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// TLS 1.0 (RFC 2246).
    Tls10,
    /// TLS 1.1 (RFC 4346).
    Tls11,
    /// TLS 1.2 (RFC 5246).
    Tls12,
    /// TLS 1.3 (RFC 8446).
    Tls13,
}

impl Version {
    /// The version as OpenSSL's client is told it.
    fn openssl(self) -> SslVersion {
        match self {
            Self::Tls10 => SslVersion::TLS1,
            Self::Tls11 => SslVersion::TLS1_1,
            Self::Tls12 => SslVersion::TLS1_2,
            Self::Tls13 => SslVersion::TLS1_3,
        }
    }
}

/// What a handshake offers.
#[derive(Debug, Clone, Copy)]
pub struct Offer<'a> {
    /// The oldest protocol version offered, and the newest.
    pub versions: (Version, Version),
    /// The TLS 1.3 suites offered, by OpenSSL's names apart by colons;
    /// OpenSSL's own where none are said.
    pub suites: Option<&'a str>,
    /// The groups a key is agreed in, the same way.
    pub groups: Option<&'a str>,
    /// The roots a certificate is checked against, and nothing the machine
    /// trusts besides; none, where none are given, and the chain is then not
    /// verified.
    pub roots: Option<&'a Path>,
    /// The protocols offered by ALPN (RFC 7301), as its list writes them --
    /// each after the byte of its length; none offered where none are given.
    pub protocols: Option<&'a [u8]>,
}

impl Offer<'_> {
    /// TLS 1.3 alone, in OpenSSL's suites and [`GROUPS`], as atomos's
    /// clients offer them, trusting nothing and offering no protocol.
    #[must_use]
    pub fn tls13() -> Self {
        Self {
            versions: (Version::Tls13, Version::Tls13),
            suites: None,
            groups: Some(GROUPS),
            roots: None,
            protocols: None,
        }
    }
}

/// What a completed handshake met, and the connection it made.
#[derive(Debug)]
pub struct Met {
    /// The version agreed.
    version: &'static str,
    /// The suite agreed.
    suite: Option<String>,
    /// The group the key was agreed in, or why the hello was not read.
    group: Result<Option<hello::Group>, hello::Error>,
    /// The server's certificate, then what it showed with it.
    chain: Vec<Shown>,
    /// Whether the chain verified, where roots were given.
    verified: Option<Result<(), Unverified>>,
    /// The connection, for what is asked over it.
    stream: SslStream<Recorded>,
}

/// Why a chain a server showed did not verify to the roots given for the
/// name: OpenSSL's verdict, in its words -- `hostname mismatch`, `unable to
/// get local issuer certificate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{verdict}")]
pub struct Unverified {
    /// OpenSSL's words for its verdict.
    verdict: &'static str,
}

/// What a certificate a server showed says of itself, read by OpenSSL:
/// the facts a checker judges it by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The DNS names among its subject's alternative names, as it writes
    /// them -- a wildcard's `*.` among them.
    pub names: Vec<String>,
    /// Its subject's common name, where it has one that is text.
    pub common_name: Option<String>,
    /// When it is valid.
    pub lifetime: Lifetime,
    /// Its key, where OpenSSL reads it.
    pub key: Option<Key>,
    /// What it is signed with.
    pub signature: Signature,
}

/// When a certificate is valid, as it says, and how that stands to the
/// moment the handshake met it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lifetime {
    /// Its beginning (`notBefore`), as OpenSSL writes a time:
    /// `Jan  1 00:00:00 2020 GMT`.
    pub begins: String,
    /// Its end (`notAfter`), the same way.
    pub ends: String,
    /// Its end in seconds since the Unix epoch, where OpenSSL can tell the
    /// difference between the two.
    pub ends_at: Option<i64>,
    /// Whether it begins after the moment it was met.
    pub not_yet: bool,
    /// Whether it ended before the moment it was met.
    pub over: bool,
}

/// A certificate's public key: its kind and its size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The kind of key.
    pub kind: KeyKind,
    /// Its size in bits, as OpenSSL counts it: the modulus of RSA's, the
    /// order of the curve's group of EC's.
    pub bits: u32,
}

/// The kind of a certificate's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    /// An elliptic curve's, of the curves of RFC 5480.
    Ec,
    /// RSA's (RFC 8017), for PKCS#1 signatures.
    Rsa,
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// Ed448 (RFC 8032).
    Ed448,
    /// Another, by OpenSSL's short name of it: `RSASSA-PSS`, `DSA`.
    Other(String),
}

/// What a certificate is signed with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// The signature's algorithm, as OpenSSL's long name says it:
    /// `sha1WithRSAEncryption`; none where OpenSSL names it not.
    pub algorithm: Option<String>,
    /// The digest under it, where it is one of the two a checker asks
    /// after.
    pub digest: SignedDigest,
}

/// The digest a certificate's signature is made over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedDigest {
    /// SHA-1 (FIPS 180-4).
    Sha1,
    /// MD5 (RFC 1321).
    Md5,
    /// Another, or none apart from the signature -- Ed25519's and Ed448's.
    Other,
}

/// The connection a handshake is made over: what the server sends is kept
/// until the handshake is over, for its hello to be read from -- the first
/// 64 KiB of it, in which the hello always is.
#[derive(Debug)]
struct Recorded {
    /// The connection, read and written within the checker's bound, which
    /// no signal ends sooner (CONTRIBUTING.md §5d rule 38).
    stream: Uninterrupted<TcpStream>,
    /// What was read from it so far, while it is kept.
    heard: Option<Vec<u8>>,
}

/// How much of what a server sends is kept for its hello: the hello, a
/// retry before it and a hybrid's share of a key are a few kilobytes.
const HEARD_AT_MOST: usize = 64 * 1024;

impl Recorded {
    /// What was kept, and no more kept from now on.
    fn heard(&mut self) -> Vec<u8> {
        self.heard.take().unwrap_or_default()
    }
}

impl Read for Recorded {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.stream.read(buffer)?;
        if let Some(heard) = &mut self.heard {
            let room = HEARD_AT_MOST.saturating_sub(heard.len());
            heard.extend_from_slice(&buffer[..count.min(room)]);
        }
        Ok(count)
    }
}

impl Write for Recorded {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buffer)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A handshake over `stream` for `name`, on the terms `offer` says: what it
/// met, or why there was none. A certificate that does not verify is no
/// reason for none -- what the server showed is reported, with why it did
/// not verify. How long each step may take is the stream's to say.
///
/// # Errors
///
/// [`Error`]: a handshake the client could not offer or begin, or that the
/// server refused or broke off.
pub fn handshake(
    stream: Uninterrupted<TcpStream>,
    name: &str,
    offer: &Offer<'_>,
) -> Result<Met, Error> {
    let refused = |why| Error::Unoffered {
        why: Refused::from(why),
    };
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(refused)?;
    let (oldest, newest) = offer.versions;
    builder
        .set_min_proto_version(Some(oldest.openssl()))
        .map_err(refused)?;
    builder
        .set_max_proto_version(Some(newest.openssl()))
        .map_err(refused)?;
    // Whatever the caller offers is offered, and whatever the server shows is
    // met: a server is asked whether it still takes what is weak, and what
    // it shows is the caller's to judge -- OpenSSL's own level would refuse
    // both before either is seen.
    builder.set_security_level(0);
    builder
        .set_cipher_list("ALL:@SECLEVEL=0")
        .map_err(refused)?;
    if let Some(suites) = offer.suites {
        builder.set_ciphersuites(suites).map_err(refused)?;
    }
    if let Some(groups) = offer.groups {
        builder.set_groups_list(groups).map_err(refused)?;
    }
    if let Some(protocols) = offer.protocols {
        builder.set_alpn_protos(protocols).map_err(refused)?;
    }
    if let Some(roots) = offer.roots {
        // Those roots and no others: `SslConnector` begins from where OpenSSL
        // looks by default, which would verify a certificate the machine
        // trusts as though the roots given did.
        let fresh = atomos_openssl::x509::store::X509StoreBuilder::new().map_err(refused)?;
        builder.set_cert_store(fresh.build());
        builder.set_ca_file(roots).map_err(refused)?;
    }
    // Verified afterwards rather than refused here: what a server shows that
    // does not verify is a finding, and not the end of the handshake.
    builder.set_verify(SslVerifyMode::NONE);
    let connector = builder.build();
    let mut configured = connector.configure().map_err(refused)?;
    configured.set_verify_hostname(offer.roots.is_some());
    let recorded = Recorded {
        stream,
        heard: Some(Vec::new()),
    };
    let mut stream = configured.connect(name, recorded).map_err(unmet)?;
    let heard = stream.get_mut().heard();
    let ssl = stream.ssl();
    let group = if ssl.version2() == Some(SslVersion::TLS1_3) {
        hello::read(&heard)
    } else {
        Ok(None)
    };
    let verified = offer.roots.map(|_| match ssl.verify_result() {
        atomos_openssl::x509::X509VerifyResult::OK => Ok(()),
        failed => Err(Unverified {
            verdict: failed.error_string(),
        }),
    });
    // The server's own certificate, and what it showed with it.
    let chain: Vec<X509> = ssl
        .peer_certificate()
        .into_iter()
        .chain(
            ssl.peer_cert_chain()
                .into_iter()
                .flat_map(|shown| shown.iter().skip(1).map(ToOwned::to_owned)),
        )
        .collect();
    Ok(Met {
        version: ssl.version_str(),
        suite: ssl.current_cipher().map(|cipher| cipher.name().to_owned()),
        group,
        chain: chain.iter().map(|certificate| shown(certificate)).collect(),
        verified,
        stream,
    })
}

/// What OpenSSL said of a handshake that did not come about.
fn unmet<S>(error: atomos_openssl::ssl::Unfinished<S>) -> Error {
    use atomos_openssl::ssl::Unfinished;
    match error {
        Unfinished::SetupFailure(why) => Error::Unbegun {
            why: Refused::from(why),
        },
        Unfinished::Failure(mid) | Unfinished::WouldBlock(mid) => Error::Unmet {
            why: atomos_error::said(&mid.into_error()),
        },
    }
}

/// What `certificate` says of itself, by OpenSSL's reading, at this
/// moment.
fn shown(certificate: &X509Ref) -> Shown {
    let names = certificate
        .subject_alt_names()
        .map_or_else(Vec::new, |names| {
            names
                .iter()
                .filter_map(|general| general.dnsname())
                .map(ToOwned::to_owned)
                .collect()
        });
    let common_name = certificate
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|entry| entry.data().to_string().ok());
    // Where OpenSSL cannot say the moment, or compare it, neither is said:
    // a lifetime unread is no finding.
    let now = Asn1Time::days_from_now(0).ok();
    let lifetime = Lifetime {
        begins: certificate.not_before().to_string(),
        ends: certificate.not_after().to_string(),
        ends_at: seconds_since_the_epoch(certificate.not_after()),
        not_yet: now
            .as_ref()
            .is_some_and(|now| certificate.not_before() > *now),
        over: now
            .as_ref()
            .is_some_and(|now| certificate.not_after() < *now),
    };
    let key = certificate.public_key().ok().map(|key| Key {
        kind: match key.id() {
            Id::EC => KeyKind::Ec,
            Id::RSA => KeyKind::Rsa,
            Id::ED25519 => KeyKind::Ed25519,
            Id::ED448 => KeyKind::Ed448,
            other => KeyKind::Other(named(other)),
        },
        bits: key.bits(),
    });
    let signed = certificate.signature_algorithm().object().nid();
    let digest = match signed.signature_algorithms().map(|both| both.digest) {
        Some(Nid::SHA1) => SignedDigest::Sha1,
        Some(Nid::MD5) => SignedDigest::Md5,
        _ => SignedDigest::Other,
    };
    Shown {
        names,
        common_name,
        lifetime,
        key,
        signature: Signature {
            algorithm: signed.long_name().ok().map(ToOwned::to_owned),
            digest,
        },
    }
}

/// `time` in seconds since the Unix epoch, as OpenSSL tells the difference
/// between the two, or `None` where it cannot.
fn seconds_since_the_epoch(time: &Asn1TimeRef) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let since = epoch.diff(time).ok()?;
    Some(i64::from(since.days) * 86_400 + i64::from(since.secs))
}

/// OpenSSL's short name of a kind of key, or its number where it has none.
fn named(kind: Id) -> String {
    Nid::from_raw(kind.as_raw())
        .short_name()
        .map_or_else(|_| kind.as_raw().to_string(), ToOwned::to_owned)
}

impl Met {
    /// The version agreed, as OpenSSL names it: `TLSv1.3`.
    #[must_use]
    pub fn version(&self) -> &'static str {
        self.version
    }

    /// The suite agreed, as OpenSSL names it: `TLS_AES_256_GCM_SHA384`.
    #[must_use]
    pub fn suite(&self) -> Option<&str> {
        self.suite.as_deref()
    }

    /// The group the key was agreed in, as the server's hello names it --
    /// none where TLS 1.2 or older was agreed, whose hello names none and
    /// is not read -- or why the hello was not read ([`hello::read`]). The
    /// handshake is OpenSSL's to agree: a hello this crate cannot read is
    /// said here, and never turns one agreed into one refused.
    ///
    /// # Errors
    ///
    /// [`hello::Error`]: why the server's hello, of TLS 1.3, was not read.
    pub fn group(&self) -> Result<Option<hello::Group>, hello::Error> {
        self.group.clone()
    }

    /// The protocol agreed by ALPN, where one was.
    #[must_use]
    pub fn protocol(&self) -> Option<&[u8]> {
        self.stream.ssl().selected_alpn_protocol()
    }

    /// The server's certificate, then what it showed with it.
    #[must_use]
    pub fn chain(&self) -> &[Shown] {
        &self.chain
    }

    /// Whether the chain verified to one of the roots for the name, within
    /// its lifetime -- and if not, why; `None` where no roots were given.
    #[must_use]
    pub fn verified(&self) -> Option<Result<(), Unverified>> {
        self.verified
    }

    /// What `name` answers `/` with, asked once with the connection closed
    /// after: what was read of the answer, up to the end of its head -- the
    /// blank line after its headers -- or 64 KiB, whichever comes first.
    /// Whether it is HTTP is the caller's to read.
    ///
    /// # Errors
    ///
    /// [`Error::Unasked`] where the request cannot be written,
    /// [`Error::Unanswered`] where the answer cannot be read.
    pub fn headers(&mut self, name: &str) -> Result<Vec<u8>, Error> {
        let request = format!("GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n");
        self.stream
            .write_all(request.as_bytes())
            .map_err(|why| Error::Unasked { why })?;
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        // Looked for in what each read added, and the three bytes before it,
        // where the end can begin: not in the whole answer again every time.
        let mut looked = 0;
        while !read[looked..].windows(4).any(|end| end == b"\r\n\r\n") && read.len() < 65536 {
            looked = read.len().saturating_sub(3);
            match self.stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => read.extend_from_slice(&buffer[..count]),
                Err(why) => return Err(Error::Unanswered { why }),
            }
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::net::TcpStream;
    use std::path::Path;
    use std::process::{Child, Stdio};

    use atomos_openssl::x509::X509;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Error, HEARD_AT_MOST, Key, KeyKind, Lifetime, Offer, Recorded, Shown, SignedDigest,
        Version, handshake, shown,
    };
    use crate::tls::{Uninterrupted, hello};

    // A TLS server for a test to ask, from OpenSSL's own command: a root and
    // a server certificate it signs, made by `openssl req` and `openssl
    // x509`, and `openssl s_server` showing it -- the reference the
    // handshake is held to. Each panics where the command fails: a test
    // that cannot make its fixture has nothing to say.

    /// `openssl` with `arguments`, in `at`, which has to succeed.
    fn openssl(at: &Path, arguments: &[&str]) {
        let done = atomos_testkit::run::command("openssl")
            .args(arguments)
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            done.status.success(),
            "openssl {arguments:?}: {}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    /// A root, and a server certificate it signs for `name`, in `at`:
    /// `root.crt` and its `root.key`, `server.crt` and `server.key`, each of
    /// a P-256 key.
    fn certificates(at: &Path, name: &str) {
        let p256 = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
        ];
        let root = ["req", "-x509", "-keyout", "root.key", "-out", "root.crt"];
        openssl(
            at,
            &[
                &root[..],
                &p256,
                &["-days", "2", "-subj", "/CN=a test's root"],
            ]
            .concat(),
        );
        let subject = format!("/CN={name}");
        let request = [
            "req",
            "-keyout",
            "server.key",
            "-out",
            "server.csr",
            "-subj",
            &subject,
        ];
        openssl(at, &[&request[..], &p256].concat());
        std::fs::write(at.join("names.ext"), format!("subjectAltName=DNS:{name}\n"))
            .expect("written");
        openssl(
            at,
            &[
                "x509",
                "-req",
                "-in",
                "server.csr",
                "-CA",
                "root.crt",
                "-CAkey",
                "root.key",
                "-CAcreateserial",
                "-out",
                "server.crt",
                "-days",
                "2",
                "-extfile",
                "names.ext",
            ],
        );
    }

    /// `openssl s_server` with `server.crt`, answering a page, with what
    /// more it is told, on the port it says it listens on -- killed when it
    /// goes.
    struct Server(Child, u16);

    impl Server {
        fn start(at: &Path, more: &[&str]) -> Self {
            let mut child = atomos_testkit::run::command("openssl")
                .args(["s_server", "-accept", "127.0.0.1:0"])
                .args(["-cert", "server.crt", "-key", "server.key", "-www"])
                .args(more)
                .current_dir(at)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("openssl s_server");
            let output = child.stdout.take().expect("its output");
            let (said, heard) = std::sync::mpsc::channel();
            // Read on once its port is said, so that it never waits on a
            // pipe nobody empties.
            std::thread::spawn(move || {
                for line in std::io::BufReader::new(output)
                    .lines()
                    .map_while(Result::ok)
                {
                    if let Some(address) = line.strip_prefix("ACCEPT ") {
                        let _ = said.send(address.to_owned());
                    }
                }
            });
            let port = heard
                .recv_timeout(Timeout::Start.duration())
                .ok()
                .and_then(|address| address.rsplit_once(':')?.1.parse().ok())
                .expect("s_server says where it listens within thirty seconds");
            Self(child, port)
        }

        fn port(&self) -> u16 {
            self.1
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-cryptography-audit-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A connection to the loopback's `port`, given ten seconds a step.
    fn connected(port: u16) -> Uninterrupted<TcpStream> {
        let stream = TcpStream::connect(("127.0.0.1", port)).expect("a connection");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    /// The test `name` run again, with `set` set and `removed` unset in its
    /// environment, its end awaited for a minute: passed, and as the one
    /// test it names -- a filter that matched nothing would pass too.
    fn again(name: &str, set: &[(&str, &std::ffi::OsStr)], removed: &[&str]) {
        let mut command = atomos_testkit::run::command(std::env::current_exe().expect("this test"));
        command
            .args(["--exact", name, "--test-threads=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (variable, value) in set {
            command.env(variable, value);
        }
        for variable in removed {
            command.env_remove(variable);
        }
        let child = command.spawn().expect("the test again");
        let (said, heard) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = said.send(child.wait_with_output());
        });
        let ran = heard
            .recv_timeout(Timeout::Start.duration())
            .expect("the test run again ends within a minute")
            .expect("its output");
        let stdout = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
    }

    #[test]
    fn what_a_server_agrees_to_and_shows_is_met_and_its_chain_verified_where_roots_are_given() {
        let temporary = directory("met");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &[]);
        let port = server.port();
        let root = at.join("root.crt");
        let mut met = handshake(
            connected(port),
            "site.test",
            &Offer {
                roots: Some(&root),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert_eq!(met.version(), "TLSv1.3");
        assert!(
            met.suite().is_some_and(|name| name.starts_with("TLS_")),
            "{:?}",
            met.suite()
        );
        assert_eq!(met.chain().len(), 1);
        // The server's certificate as `openssl x509` reads it.
        let leaf = &met.chain()[0];
        assert_eq!(leaf.names, ["site.test"]);
        assert_eq!(leaf.common_name.as_deref(), Some("site.test"));
        assert_eq!(
            leaf.key,
            Some(Key {
                kind: KeyKind::Ec,
                bits: 256
            })
        );
        assert_eq!(
            leaf.signature.algorithm.as_deref(),
            Some("ecdsa-with-SHA256")
        );
        assert_eq!(leaf.signature.digest, SignedDigest::Other);
        assert!(!leaf.lifetime.not_yet && !leaf.lifetime.over);
        assert_eq!(met.verified(), Some(Ok(())));
        let head = met.headers("site.test").expect("an answer");
        assert!(head.starts_with(b"HTTP/1."), "{head:?}");
        assert!(head.windows(4).any(|end| end == b"\r\n\r\n"), "{head:?}");
        // The server answers one connection at a time.
        drop(met);
        // Another name: met all the same, and said not to verify.
        let other = handshake(
            connected(port),
            "other.test",
            &Offer {
                roots: Some(&root),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        // Said in OpenSSL's words.
        let verdict = other
            .verified()
            .and_then(Result::err)
            .expect("not verified for another name");
        assert_eq!(atomos_error::said(&verdict), "hostname mismatch");
        drop(other);
        // No roots: nothing is verified, and what is shown is met.
        let unrooted = handshake(connected(port), "site.test", &Offer::tls13()).expect("met");
        assert_eq!(unrooted.verified(), None);
        assert_eq!(unrooted.chain().len(), 1);
    }

    #[test]
    fn an_answer_refused_after_the_handshake_is_said_not_read() {
        // A server that requires a certificate of its clients meets the
        // handshake in TLS 1.3 and refuses at the first request of a client
        // that showed none: what `headers` reads is the refusal, said.
        let temporary = directory("refused");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-Verify", "1", "-CAfile", "root.crt"]);
        let mut met =
            handshake(connected(server.port()), "site.test", &Offer::tls13()).expect("a handshake");
        let refused = met.headers("site.test").expect_err("refused");
        assert!(
            matches!(refused, Error::Unanswered { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).starts_with("reading the answer to /: "),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_request_that_cannot_be_written_is_said_unasked() {
        // The connection's deadline passed before the request: the write is
        // refused, and nothing is read.
        let temporary = directory("unasked");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3"]);
        let mut met =
            handshake(connected(server.port()), "site.test", &Offer::tls13()).expect("a handshake");
        met.stream
            .get_mut()
            .stream
            .set_deadline(Some(std::time::Instant::now()));
        let unasked = met.headers("site.test").expect_err("unasked");
        // OpenSSL says the write failed, the system's timeout under it.
        assert!(
            matches!(unasked, Error::Unasked { .. }),
            "{}",
            atomos_error::said(&unasked)
        );
        assert!(
            atomos_error::said(&unasked).starts_with("asking for /: "),
            "{}",
            atomos_error::said(&unasked)
        );
    }

    #[test]
    fn an_answer_that_ends_before_its_head_does_is_what_was_read() {
        // A server of the policy's own that answers with a status line and
        // closes, as TLS closes, before its headers end: what it sent is
        // what is read, and whether it is an answer is the caller's to say.
        let server = crate::tls::Server::self_certified("site.test").expect("a server");
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("a client");
            let mut tls = server.accept(stream).expect("a handshake");
            let mut request = [0_u8; 16];
            tls.read_exact(&mut request).expect("the request begins");
            tls.write_all(b"HTTP/1.1 200 OK\r\nServer: x\r\n")
                .expect("written");
            tls.close();
        });
        let mut met =
            handshake(connected(port), "site.test", &Offer::tls13()).expect("a handshake");
        assert_eq!(
            met.headers("site.test").expect("what was read"),
            b"HTTP/1.1 200 OK\r\nServer: x\r\n"
        );
        serving.join().expect("the server ends");
    }

    /// Set in the test run again, for the part of it that runs there.
    const AGAIN: &str = "ATOMOS_CRYPTOGRAPHY_TEST_AUDIT_AGAIN";

    #[test]
    fn a_chain_is_verified_against_the_roots_given_and_nothing_the_machine_trusts() {
        // The server's root is one the machine trusts -- `SSL_CERT_FILE`
        // names it, in a run of its own -- and not among the roots given: not
        // verified, as a certificate of a public authority is not one of the
        // instance's (§12f).
        if let Some(port) = std::env::var_os(AGAIN) {
            let port = port.to_string_lossy().parse().expect("a port");
            let other = directory("other");
            certificates(other.path(), "site.test");
            let given = other.path().join("root.crt");
            let met = handshake(
                connected(port),
                "site.test",
                &Offer {
                    roots: Some(&given),
                    ..Offer::tls13()
                },
            )
            .expect("a handshake");
            let verdict = met
                .verified()
                .and_then(Result::err)
                .expect("not verified by roots that are not its own");
            assert_eq!(
                atomos_error::said(&verdict),
                "unable to get local issuer certificate"
            );
            return;
        }
        let temporary = directory("machine");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &[]);
        let port = server.port().to_string();
        let root = at.join("root.crt");
        again(
            "tls::audit::tests::a_chain_is_verified_against_the_roots_given_and_nothing_the_machine_trusts",
            &[(AGAIN, port.as_ref()), ("SSL_CERT_FILE", root.as_os_str())],
            &["SSL_CERT_DIR"],
        );
    }

    #[test]
    fn the_group_a_key_is_agreed_in_is_read_from_the_server_s_hello() {
        let temporary = directory("group");
        let at = temporary.path();
        certificates(at, "site.test");
        let met = |more: &[&str], versions: (Version, Version)| {
            let server = Server::start(at, more);
            let met = handshake(
                connected(server.port()),
                "site.test",
                &Offer {
                    versions,
                    ..Offer::tls13()
                },
            )
            .expect("a handshake");
            met.group()
                .expect("the hello read")
                .map(|group| group.to_string())
        };
        let tls13 = (Version::Tls13, Version::Tls13);
        // OpenSSL's own server, which prefers the hybrid; and one that has
        // only X25519.
        assert_eq!(met(&[], tls13).as_deref(), Some("X25519MLKEM768"));
        assert_eq!(
            met(&["-groups", "X25519"], tls13).as_deref(),
            Some("x25519")
        );
        // One with P-256 alone: no share of it was sent, so it asks again,
        // and the hello after its retry is read.
        assert_eq!(
            met(&["-groups", "P-256"], tls13).as_deref(),
            Some("secp256r1")
        );
        // TLS 1.2: its hello names no group.
        assert_eq!(met(&["-tls1_2"], (Version::Tls12, Version::Tls12)), None);
    }

    #[test]
    fn each_version_offered_is_the_one_openssl_s_client_is_told() {
        use atomos_openssl::ssl::SslVersion;

        for (version, openssl) in [
            (Version::Tls10, SslVersion::TLS1),
            (Version::Tls11, SslVersion::TLS1_1),
            (Version::Tls12, SslVersion::TLS1_2),
            (Version::Tls13, SslVersion::TLS1_3),
        ] {
            assert_eq!(version.openssl(), openssl, "{version:?}");
        }
    }

    #[test]
    fn what_openssl_passes_over_before_a_hello_is_no_refusal_and_no_blind_spot() {
        use atomos_testkit::prefaced::Prefaced;

        let temporary = directory("prefaced");
        let at = temporary.path();
        certificates(at, "site.test");
        let tls12 = (Version::Tls12, Version::Tls12);
        let tls13 = (Version::Tls13, Version::Tls13);
        // OpenSSL's own server, of TLS 1.2 and 1.3, behind a relay that
        // sends its preface first.
        let met = |preface: &[u8], versions| {
            let server = Server::start(at, &[]);
            let relay = Prefaced::start(server.port(), preface.to_vec());
            handshake(
                connected(relay.port()),
                "site.test",
                &Offer {
                    versions,
                    ..Offer::tls13()
                },
            )
            .map(|met| (met.version(), met.group()))
        };
        // A warning, `unrecognized_name`, as a server of TLS 1.2 may send
        // before its hello; and an empty `HelloRequest`.
        let warning = [21, 3, 3, 0, 2, 1, 112];
        let request = [22, 3, 3, 0, 4, 0, 0, 0, 0];
        for preface in [&warning[..], &request] {
            // TLS 1.2 agreed is TLS 1.2 agreed: its hello is not read.
            assert!(
                matches!(met(preface, tls12), Ok(("TLSv1.2", Ok(None)))),
                "{preface:?}"
            );
            // And under TLS 1.3, OpenSSL's client passes over the same
            // before its hello -- so does the reader.
            assert!(
                matches!(
                    met(preface, tls13),
                    Ok(("TLSv1.3", Ok(Some(hello::Group(0x11ec)))))
                ),
                "{preface:?}"
            );
        }
        // The hello behind more than the reader keeps -- five records of
        // `HelloRequest`s, 80 KiB, which OpenSSL passes over -- is agreed all
        // the same, and said to be unread.
        let flood = [&[22, 3, 3, 0x40, 0][..], &[0; 0x4000]].concat().repeat(5);
        assert!(matches!(
            met(&flood, tls13),
            Ok(("TLSv1.3", Err(hello::Error::Cut)))
        ));
        // Five warnings in a row are more than OpenSSL takes: no handshake.
        assert!(met(&warning.repeat(5), tls13).is_err());
    }

    #[test]
    fn what_was_heard_is_kept_up_to_its_bound_and_then_no_more() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let sent = vec![7_u8; HEARD_AT_MOST + 10];
        let sending = sent.clone();
        let server = std::thread::spawn(move || {
            let (mut accepted, _) = listener.accept().expect("a connection");
            accepted.write_all(&sending).expect("written");
            let mut echoed = [0_u8; 2];
            accepted.read_exact(&mut echoed).expect("read");
            echoed
        });
        let mut recorded = Recorded {
            stream: connected(port),
            heard: Some(Vec::new()),
        };
        let mut read = Vec::new();
        let mut buffer = [0_u8; 4096];
        while read.len() < sent.len() {
            let count = recorded.read(&mut buffer).expect("read");
            read.extend_from_slice(&buffer[..count]);
        }
        recorded.write_all(b"ok").expect("written");
        recorded.flush().expect("flushed");
        assert_eq!(server.join().expect("the server"), *b"ok");
        assert_eq!(recorded.heard().len(), HEARD_AT_MOST);
        // Once taken, nothing more is kept.
        assert_eq!(recorded.heard(), Vec::<u8>::new());
    }

    #[test]
    fn a_protocol_offered_by_alpn_is_agreed_where_the_server_speaks_it() {
        // OpenSSL's server told the one protocol NTS's key exchange agrees
        // (RFC 8915 section 4): offered it, the client is agreed it; offered
        // nothing, nothing is agreed.
        let temporary = directory("alpn");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-alpn", "ntske/1"]);
        let port = server.port();
        let offered = |protocols| {
            handshake(
                connected(port),
                "site.test",
                &Offer {
                    protocols,
                    ..Offer::tls13()
                },
            )
        };
        let agreed = offered(Some(b"\x07ntske/1")).expect("a handshake");
        assert_eq!(agreed.protocol(), Some(&b"ntske/1"[..]));
        drop(agreed);
        let unasked = offered(None).expect("a handshake");
        assert_eq!(unasked.protocol(), None);
        drop(unasked);
        // A list ALPN cannot carry -- a length past its end: offered by no
        // client.
        assert!(
            offered(Some(b"\x09ntske/1"))
                .is_err_and(|error| matches!(error, Error::Unoffered { .. }))
        );
    }

    #[test]
    fn what_a_server_does_not_take_is_no_handshake() {
        let temporary = directory("refused");
        let at = temporary.path();
        certificates(at, "site.test");
        let server = Server::start(at, &["-tls1_3", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]);
        let port = server.port();
        let offered = |offer: &Offer<'_>| handshake(connected(port), "site.test", offer);
        let older = offered(&Offer {
            versions: (Version::Tls12, Version::Tls12),
            ..Offer::tls13()
        });
        assert!(
            older.is_err_and(|error| matches!(error, Error::Unmet { .. })
                && atomos_error::said(&error).starts_with("no handshake: "))
        );
        assert!(
            offered(&Offer {
                suites: Some("TLS_CHACHA20_POLY1305_SHA256"),
                ..Offer::tls13()
            })
            .is_err()
        );
        let agreed = offered(&Offer {
            suites: Some("TLS_AES_256_GCM_SHA384"),
            groups: Some("X25519"),
            ..Offer::tls13()
        })
        .expect("a handshake");
        assert_eq!(agreed.suite(), Some("TLS_AES_256_GCM_SHA384"));
        // The server answers one connection at a time.
        drop(agreed);
        // No groups said: OpenSSL's own are offered, the hybrid among them.
        let own = offered(&Offer {
            groups: None,
            ..Offer::tls13()
        })
        .expect("a handshake");
        assert_eq!(
            own.group()
                .as_ref()
                .expect("the hello read")
                .map(|group| group.to_string())
                .as_deref(),
            Some("X25519MLKEM768")
        );
        drop(own);
        // A suite or a group the client cannot offer at all: no handshake
        // either, and said why.
        for (suites, groups) in [(None, Some("no-such-group")), (Some("no-such-suite"), None)] {
            let unoffered = offered(&Offer {
                suites,
                groups,
                ..Offer::tls13()
            });
            assert!(
                unoffered.is_err_and(|error| matches!(error, Error::Unoffered { .. })
                    && atomos_error::said(&error).starts_with("OpenSSL's client: ")),
                "{suites:?} {groups:?}"
            );
        }
        // Roots that are no file: refused before anything is sent.
        let nowhere = at.join("no-such-roots.crt");
        assert!(
            offered(&Offer {
                roots: Some(&nowhere),
                ..Offer::tls13()
            })
            .is_err_and(|error| matches!(error, Error::Unoffered { .. }))
        );
    }

    #[test]
    fn a_name_no_hello_can_carry_is_no_handshake_begun() {
        // A server name of more than 255 bytes, which the extension cannot
        // carry (RFC 6066 section 3): OpenSSL refuses to begin.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let long = format!("{}.test", "a".repeat(256));
        let unbegun = handshake(connected(port), &long, &Offer::tls13()).expect_err("unbegun");
        assert!(
            matches!(unbegun, Error::Unbegun { .. }),
            "{}",
            atomos_error::said(&unbegun)
        );
        assert!(
            atomos_error::said(&unbegun).starts_with("no handshake: "),
            "{}",
            atomos_error::said(&unbegun)
        );
    }

    /// The facts a certificate `openssl req -x509` makes in a directory of
    /// its own, with `more`, says of itself.
    fn made(more: &[&str]) -> Shown {
        let temporary = directory("shown");
        let at = temporary.path();
        openssl(
            at,
            &[
                &[
                    "req", "-x509", "-nodes", "-keyout", "key.pem", "-out", "cert.pem",
                ][..],
                more,
            ]
            .concat(),
        );
        let pem = std::fs::read(at.join("cert.pem")).expect("the certificate");
        shown(&X509::from_pem(&pem).expect("a certificate"))
    }

    #[test]
    fn a_weak_certificate_says_its_key_its_digest_and_its_end() {
        // RSA of 2048 bits, signed with SHA-1, ended in 2020.
        let weak = made(&[
            "-newkey",
            "rsa:2048",
            "-sha1",
            "-subj",
            "/CN=site.test",
            "-addext",
            "subjectAltName=DNS:site.test,DNS:*.Office.test,IP:127.0.0.1",
            "-not_before",
            "20190101000000Z",
            "-not_after",
            "20200101000000Z",
        ]);
        assert_eq!(
            weak,
            Shown {
                // An address is no DNS name; a wildcard is written as given.
                names: vec!["site.test".to_owned(), "*.Office.test".to_owned()],
                common_name: Some("site.test".to_owned()),
                lifetime: Lifetime {
                    begins: "Jan  1 00:00:00 2019 GMT".to_owned(),
                    ends: "Jan  1 00:00:00 2020 GMT".to_owned(),
                    ends_at: Some(1_577_836_800),
                    not_yet: false,
                    over: true,
                },
                key: Some(Key {
                    kind: KeyKind::Rsa,
                    bits: 2048
                }),
                signature: super::Signature {
                    algorithm: Some("sha1WithRSAEncryption".to_owned()),
                    digest: SignedDigest::Sha1,
                },
            }
        );
        // MD5, and a lifetime that has not begun.
        let md5 = made(&[
            "-newkey",
            "rsa:2048",
            "-md5",
            "-subj",
            "/CN=site.test",
            "-not_before",
            "20990101000000Z",
            "-not_after",
            "21000101000000Z",
        ]);
        assert_eq!(md5.signature.digest, SignedDigest::Md5);
        assert_eq!(
            md5.signature.algorithm.as_deref(),
            Some("md5WithRSAEncryption")
        );
        assert!(md5.lifetime.not_yet && !md5.lifetime.over);
        // No alternative names at all: none.
        assert_eq!(md5.names, Vec::<String>::new());
    }

    #[test]
    fn each_kind_of_key_is_said_and_one_of_no_kind_asked_for_by_its_name() {
        let kind =
            |more: &[&str]| made(&[more, &["-subj", "/O=no common name", "-days", "1"]].concat());
        let ed25519 = kind(&["-newkey", "ed25519"]);
        assert_eq!(
            ed25519.key,
            Some(Key {
                kind: KeyKind::Ed25519,
                bits: 256
            })
        );
        // Signed without a digest apart from the signature, and named
        // without a common name.
        assert_eq!(ed25519.signature.digest, SignedDigest::Other);
        assert_eq!(ed25519.signature.algorithm.as_deref(), Some("ED25519"));
        assert_eq!(ed25519.common_name, None);
        assert_eq!(
            kind(&["-newkey", "ed448"]).key.map(|key| key.kind),
            Some(KeyKind::Ed448)
        );
        assert_eq!(
            kind(&["-newkey", "rsa-pss", "-pkeyopt", "rsa_keygen_bits:2048"]).key,
            Some(Key {
                kind: KeyKind::Other("RSASSA-PSS".to_owned()),
                bits: 2048
            })
        );
        // A kind OpenSSL has no name for is said by its number.
        assert_eq!(super::named(atomos_openssl::pkey::Id::from_raw(-7)), "-7");
    }
}
