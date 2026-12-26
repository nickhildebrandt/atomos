// SPDX-License-Identifier: Apache-2.0

//! The TLS checker (Q-249): what a server of the machine's -- a site, a
//! clock's keys -- shows a client, held to atomos's narrow idea of safe
//! (docs/boot/testd.md, "A TLS server, audited"). Run by the prober inside
//! the namespace it asks from, as `audit-tls`, it says each finding on a
//! line of its own, and none where it found none.
//!
//! - TLS 1.3 is agreed, and TLS 1.2, 1.1 and 1.0, each offered alone, are
//!   refused: forward secrecy and an AEAD come with 1.3, and nothing older
//!   is needed by any client atomos serves.
//! - Of TLS 1.3's suites, `TLS_AES_128_CCM_8_SHA256` is refused: its tag is
//!   eight bytes. The others are AEADs with a full tag.
//! - Of the groups a key is agreed in, `ffdhe2048` is refused: it holds 112
//!   bits, where everything else the machine chooses holds 128.
//! - A client that offers the hybrid X25519MLKEM768 as atomos's clients do
//!   agrees its key in it (decision 0066) -- read from the server's hello --
//!   and so does one that lists it but sends a share of X25519 alone, which
//!   the server asks again for the hybrid's; one that offers X25519 alone is
//!   still served. A server of Debian 13's that has no hybrid is held to
//!   the group it agrees instead, so that the day it has one is seen:
//!   chrony's NTS key exchange, whose `GnuTLS` 3.8.9 has no ML-KEM, X25519.
//!   Whether a handshake is agreed is OpenSSL's to say alone: a hello the
//!   checker cannot read is a finding of its own, never a refusal.
//! - The certificate is for the name, within its lifetime now, and chains
//!   to the root its clients trust, where the prober holds it; its key is EC
//!   of 256 bits or more, RSA of 3072 or more, or Ed25519 or Ed448; nothing
//!   shown is signed with SHA-1 or MD5.
//! - A page is answered with Strict-Transport-Security, a year at least.
//!
//! Not asked: whether a certificate was revoked -- no CA atomos uses for a
//! machine's server writes where to ask, and its certificates live hours or
//! days -- SSL 3 and 2, which Debian's OpenSSL cannot offer, and the keys of
//! the CA's own chain, which are the CA's choice.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_error::said;
use openssl::asn1::Asn1Time;
use openssl::nid::Nid;
use openssl::pkey::Id;
use openssl::ssl::SslVersion;
use openssl::x509::{X509, X509Ref};

use crate::handshake::{Met, Offer, handshake, headers};

/// How long one connection, and each read or write on it, may take.
const WITHIN: Duration = Duration::from_secs(10);

/// A connection to `address`, made within [`WITHIN`] and given as long for
/// each read and write on it, which no signal ends sooner -- a stop and a
/// continue of the checker is no finding: a server that takes it and says
/// nothing fails the claim then, as one that is not there fails it at once.
fn connected(address: SocketAddrV4) -> Result<Uninterrupted<TcpStream>, String> {
    let stream = TcpStream::connect_timeout(&address.into(), WITHIN)
        .map_err(|error| format!("{address}: {}", said(&error)))?;
    Ok(Uninterrupted::new(stream, WITHIN))
}

/// The shortest Strict-Transport-Security a page may say: a year.
const A_YEAR: u64 = 31_536_000;

/// The versions older than TLS 1.3 a client may offer, each alone.
const OLDER: [(SslVersion, &str); 3] = [
    (SslVersion::TLS1_2, "TLS 1.2"),
    (SslVersion::TLS1_1, "TLS 1.1"),
    (SslVersion::TLS1, "TLS 1.0"),
];

/// The TLS 1.3 suites a server is to refuse.
const REFUSED_SUITES: [&str; 1] = ["TLS_AES_128_CCM_8_SHA256"];

/// The groups a server is to refuse.
const REFUSED_GROUPS: [&str; 1] = ["ffdhe2048"];

/// The hybrid of X25519 and ML-KEM-768, as IANA names it: the group a client
/// that offers it agrees its key in with a server of atomos's (decision
/// 0066).
const HYBRID: &str = "X25519MLKEM768";

/// The group the classical fallback of a client without the hybrid offers
/// alone, which a server that agrees the hybrid still takes.
const FALLBACK: &str = "x25519";

/// The groups of a client that lists the hybrid first and sends a share of
/// X25519 alone: a server that prefers the hybrid asks it again for the
/// hybrid's share, rather than agreeing the classical key it was sent.
const LISTED_NOT_SHARED: &str = "X25519MLKEM768:*X25519";

/// The usage `audit-tls` says when it is called otherwise.
const USAGE: &str = "audit-tls: <address> <port> <name> <root|-> <page|bare|nts>";

/// What a server speaks once its handshake is made, as `audit-tls` is told
/// it by the claim that knows which server it audits: how it is met, and the
/// group its key is held to (decision 0066).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Served {
    /// A site: its page's headers asked too.
    Page,
    /// Something met by its handshake alone.
    Bare,
    /// chrony's NTS key exchange (RFC 8915).
    Nts,
}

impl Served {
    /// What `audit-tls` is told, read: `page`, `bare`, `nts`.
    fn written(what: &str) -> Option<Self> {
        match what {
            "page" => Some(Self::Page),
            "bare" => Some(Self::Bare),
            "nts" => Some(Self::Nts),
            _ => None,
        }
    }

    /// The group a client offering atomos's groups ([`Offer::tls13`]) agrees
    /// its key in with the server: the hybrid (decision 0066), but for the
    /// server of Debian 13's that has none -- held to the group it agrees
    /// instead, so that a change is seen when it comes.
    fn agreed(self) -> &'static str {
        match self {
            // chrony speaks TLS with GnuTLS, whose 3.8.9 has no ML-KEM: it
            // picks X25519 from what the client shares.
            Self::Nts => FALLBACK,
            Self::Page | Self::Bare => HYBRID,
        }
    }
}

/// `audit-tls <address> <port> <name> <root|-> <page|bare|nts>`:
/// what the server at the address shows a client for the name, said finding
/// by finding.
pub(crate) fn audit(arguments: &[String]) -> ExitCode {
    let (address, name, root, served) = match told(arguments) {
        Ok(told) => told,
        Err(why) => {
            eprintln!("{why}");
            return ExitCode::FAILURE;
        }
    };
    let found = findings(address, name, root, served);
    for finding in &found {
        println!("{finding}");
    }
    if found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// What `audit-tls` is told, read: the server's address, the name, the
/// root where one is held (`-` where none is) and how the server is met --
/// or what to say instead, where it is told otherwise.
fn told(arguments: &[String]) -> Result<(SocketAddrV4, &str, Option<&Path>, Served), String> {
    let [address, port, name, root, what] = arguments else {
        return Err(USAGE.to_owned());
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        return Err(format!(
            "audit-tls: {address}:{port} is no address and port"
        ));
    };
    let served = Served::written(what).ok_or_else(|| USAGE.to_owned())?;
    let root = (root != "-").then(|| Path::new(root.as_str()));
    Ok((SocketAddrV4::new(address, port), name, root, served))
}

/// Each finding of the server at `address` for `name`, trusting `root` where
/// one is held, met as what it `served` says.
fn findings(address: SocketAddrV4, name: &str, root: Option<&Path>, served: Served) -> Vec<String> {
    let offered = |offer: &Offer<'_>| -> Result<Met, String> {
        let stream = connected(address)?;
        handshake(stream, name, offer).map_err(|error| said(&error))
    };
    let mut found = Vec::new();
    let mut met = match offered(&Offer {
        roots: root,
        ..Offer::tls13()
    }) {
        Ok(met) => met,
        // Nothing more is asked of a server that does not speak TLS 1.3: all
        // that follows is of what it agrees to.
        Err(why) => return vec![format!("TLS 1.3 is not agreed: {why}")],
    };
    let expected = served.agreed();
    found.extend(group(&met, expected));
    found.extend(certificate(&met, name));
    if served == Served::Page {
        found.extend(match headers(&mut met.stream, name) {
            Ok(head) => strict(&head),
            Err(error) => Some(said(&error)),
        });
    }
    // Closed before the next is opened: a server that takes one connection
    // at a time would otherwise refuse each by keeping it waiting.
    drop(met);
    // What is to be refused is offered with all OpenSSL has beside it -- its
    // own groups, not atomos's -- so that a server that takes it only with
    // a group of its own choosing is found out too.
    for (version, said) in OLDER {
        if offered(&Offer {
            versions: (version, version),
            groups: None,
            ..Offer::tls13()
        })
        .is_ok()
        {
            found.push(format!("{said} is agreed"));
        }
    }
    for suite in REFUSED_SUITES {
        if offered(&Offer {
            suites: Some(suite),
            groups: None,
            ..Offer::tls13()
        })
        .is_ok()
        {
            found.push(format!("the suite {suite} is agreed"));
        }
    }
    for group in REFUSED_GROUPS {
        if offered(&Offer {
            groups: Some(group),
            ..Offer::tls13()
        })
        .is_ok()
        {
            found.push(format!("the group {group} is agreed"));
        }
    }
    if expected == HYBRID {
        if offered(&Offer {
            groups: Some(FALLBACK),
            ..Offer::tls13()
        })
        .is_err()
        {
            found.push(format!(
                "a client without the hybrid, offering {FALLBACK} alone, is refused"
            ));
        }
        let said = "a client that lists the hybrid and shares a key of x25519 alone";
        found.extend(
            match offered(&Offer {
                groups: Some(LISTED_NOT_SHARED),
                ..Offer::tls13()
            }) {
                Ok(met) => group(&met, HYBRID).map(|why| format!("{said}: {why}")),
                Err(why) => Some(format!("{said} is refused: {why}")),
            },
        );
    }
    found
}

/// What is wrong with the group `met` agreed its key in, where it is not
/// `expected` -- or where the server's hello, though OpenSSL agreed to it,
/// was not read.
fn group(met: &Met, expected: &str) -> Option<String> {
    match &met.group {
        Ok(Some(group)) if group.to_string() == expected => None,
        Ok(Some(group)) => Some(format!(
            "the key is agreed in {group}, where {expected} is asked of it"
        )),
        Ok(None) => Some(format!(
            "the server's hello names no group, where {expected} is asked of it"
        )),
        Err(why) => Some(format!(
            "TLS {} is agreed, but the server's hello is not read: {why}",
            met.version.trim_start_matches("TLSv")
        )),
    }
}

/// What is wrong with the certificate `met` showed for `name`: not verified
/// to the root where one was held, not for the name, outside its lifetime,
/// a key too weak, a signature of SHA-1 or MD5 anywhere in what it showed.
fn certificate(met: &Met, name: &str) -> Vec<String> {
    let Some(leaf) = met.chain.first() else {
        return vec!["no certificate is shown".to_owned()];
    };
    let mut found = Vec::new();
    if let Some(Err(why)) = &met.verified {
        found.push(format!("the certificate does not verify: {why}"));
    }
    if !named(leaf, name) {
        found.push(format!("the certificate is not for {name}"));
    }
    found.extend(lifetime(leaf));
    found.extend(strength(leaf));
    found.extend(met.chain.iter().filter_map(signed_weakly));
    found
}

/// Whether `certificate` names `name` among its DNS names: the same, or
/// under a wildcard for one label.
fn named(certificate: &X509Ref, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    certificate.subject_alt_names().is_some_and(|names| {
        names
            .iter()
            .filter_map(|general| general.dnsname())
            .map(str::to_ascii_lowercase)
            .any(|dns| {
                dns == name
                    || dns.strip_prefix("*.").is_some_and(|under| {
                        name.split_once('.')
                            .is_some_and(|(label, rest)| !label.is_empty() && rest == under)
                    })
            })
    })
}

/// Why `certificate` is outside its lifetime now, where it is.
fn lifetime(certificate: &X509Ref) -> Option<String> {
    let now = Asn1Time::days_from_now(0).ok()?;
    if certificate.not_before() > now {
        Some(format!(
            "the certificate is not valid before {}",
            certificate.not_before()
        ))
    } else if certificate.not_after() < now {
        Some(format!(
            "the certificate ended at {}",
            certificate.not_after()
        ))
    } else {
        None
    }
}

/// Why the key of `certificate` is too weak, where it is: EC under 256
/// bits, RSA under 3072, or a kind of key that is neither, nor Ed25519 or
/// Ed448.
fn strength(certificate: &X509Ref) -> Option<String> {
    let key = certificate.public_key().ok()?;
    let bits = key.bits();
    match key.id() {
        Id::EC if bits >= 256 => None,
        Id::RSA if bits >= 3072 => None,
        Id::ED25519 | Id::ED448 => None,
        Id::EC => Some(format!("the certificate's key is EC of {bits} bits")),
        Id::RSA => Some(format!("the certificate's key is RSA of {bits} bits")),
        other => Some(format!(
            "the certificate's key is of a kind not asked for: {other:?}"
        )),
    }
}

/// Why `certificate` is signed weakly, where it is: with SHA-1 or MD5.
fn signed_weakly(certificate: &X509) -> Option<String> {
    let signed = certificate.signature_algorithm().object().nid();
    let digest = signed.signature_algorithms()?.digest;
    [Nid::SHA1, Nid::MD5].contains(&digest).then(|| {
        format!(
            "{} is signed with {}",
            subject(certificate),
            signed.long_name().unwrap_or("a weak digest")
        )
    })
}

/// Who `certificate` is for, by its common name.
fn subject(certificate: &X509Ref) -> String {
    certificate
        .subject_name()
        .entries_by_nid(Nid::COMMONNAME)
        .next()
        .and_then(|entry| entry.data().to_string().ok())
        .map_or_else(
            || "a certificate".to_owned(),
            |name| format!("the certificate of {name}"),
        )
}

/// Why a page's headers `head` do not say Strict-Transport-Security for a
/// year at least, where they do not.
fn strict(head: &str) -> Option<String> {
    let said = head.lines().skip(1).find_map(|line| {
        let (header, value) = line.split_once(':')?;
        header
            .trim()
            .eq_ignore_ascii_case("strict-transport-security")
            .then(|| value.trim().to_owned())
    });
    let Some(said) = said else {
        return Some("the page says no Strict-Transport-Security".to_owned());
    };
    let age = said.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        key.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| value.trim().trim_matches('"').parse::<u64>().ok())?
    });
    match age {
        Some(age) if age >= A_YEAR => None,
        _ => Some(format!(
            "the page's Strict-Transport-Security is {said:?}, not a year at least"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use atomos_testkit::listening;
    use atomos_testkit::timeout::Timeout;

    use super::{Served, findings, named, strict};

    /// A directory of the test's own, gone when the test is.
    fn directory(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-testd-tls-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A certificate of its own for `names` in `at`, `server.crt` and
    /// `server.key`, made by `openssl req` with `key` and `more`.
    fn certificate(at: &Path, key: &[&str], names: &str, more: &[&str]) {
        let done = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-nodes",
                "-keyout",
                "server.key",
                "-out",
                "server.crt",
            ])
            .args(key)
            .args(["-subj", "/CN=site.test", "-addext"])
            .arg(format!("subjectAltName={names}"))
            .args(more)
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
    }

    /// `openssl s_server` on a port of its own with `server.crt`, answering
    /// a page, with `more` said to it -- killed when it goes. The port is the
    /// one it says it listens on, once it does: one picked beforehand was
    /// taken in between, under a test run that binds many.
    struct Server(Child, u16);

    impl Server {
        fn start(at: &Path, more: &[&str]) -> Self {
            use std::io::BufRead as _;
            let mut child = Command::new("openssl")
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
            // Read on once its port is said, so that it never waits on a pipe
            // nobody empties.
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

        fn at(&self) -> SocketAddrV4 {
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, self.1)
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// A key of EC's P-256.
    const EC: [&str; 4] = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];

    #[test]
    fn a_server_of_tls_1_3_alone_with_a_certificate_for_its_name_holds() {
        let temporary = directory("holds");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        // OpenSSL's own server takes ffdhe2048 unless told otherwise; the
        // hybrid in a tuple of its own (OpenSSL 3.5), so that a client that
        // lists it but shares X25519 is asked again for it.
        let server = Server::start(at, &["-tls1_3", "-groups", "X25519MLKEM768/X25519:P-256"]);
        // Its certificate its own root.
        let root = at.join("server.crt");
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), Served::Bare),
            Vec::<String>::new()
        );
        // Unrooted, the same: what the prober does not hold is not asked.
        assert_eq!(
            findings(server.at(), "site.test", None, Served::Bare),
            Vec::<String>::new()
        );
        // As a page, its headers are asked: s_server says no
        // Strict-Transport-Security.
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), Served::Page),
            ["the page says no Strict-Transport-Security"]
        );
        // Asked for another name.
        let other = findings(server.at(), "other.test", Some(&root), Served::Bare);
        assert!(
            other
                .iter()
                .any(|found| found.starts_with("the certificate does not verify: "))
                && other.contains(&"the certificate is not for other.test".to_owned()),
            "{other:?}"
        );
    }

    #[test]
    fn a_server_that_takes_what_is_weak_is_found_out_for_each_of_it() {
        let temporary = directory("weak");
        let at = temporary.path();
        certificate(
            at,
            &["-newkey", "rsa:2048", "-sha1"],
            "DNS:site.test",
            &[
                "-not_before",
                "20190101000000Z",
                "-not_after",
                "20200101000000Z",
            ],
        );
        let server = Server::start(
            at,
            &[
                "-cipher",
                "ALL:@SECLEVEL=0",
                "-ciphersuites",
                "TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_8_SHA256",
                "-groups",
                "X25519:ffdhe2048",
            ],
        );
        let found = findings(
            server.at(),
            "site.test",
            Some(&at.join("server.crt")),
            Served::Bare,
        );
        for expected in [
            "the certificate's key is RSA of 2048 bits",
            "the certificate of site.test is signed with sha1WithRSAEncryption",
            "the certificate ended at Jan  1 00:00:00 2020 GMT",
            "TLS 1.2 is agreed",
            "the suite TLS_AES_128_CCM_8_SHA256 is agreed",
            "the group ffdhe2048 is agreed",
        ] {
            assert!(
                found.contains(&expected.to_owned()),
                "{expected:?} in {found:?}"
            );
        }
    }

    #[test]
    fn a_server_without_the_hybrid_or_without_the_fallback_is_found_out() {
        let temporary = directory("hybrid");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let root = at.join("server.crt");
        let found = |groups: &str, served: Served| {
            let server = Server::start(at, &["-tls1_3", "-groups", groups]);
            findings(server.at(), "site.test", Some(&root), served)
        };
        // X25519 preferred to the hybrid it has, by the server's own order.
        let unshared = "a client that lists the hybrid and shares a key of x25519 alone: ";
        assert_eq!(
            found("X25519/X25519MLKEM768", Served::Bare),
            [
                "the key is agreed in x25519, where X25519MLKEM768 is asked of it".to_owned(),
                format!(
                    "{unshared}the key is agreed in x25519, where X25519MLKEM768 is asked of it"
                ),
            ]
        );
        // The hybrid and X25519 as one choice: a client that shares X25519
        // alone gets it, though it lists the hybrid.
        assert_eq!(
            found("X25519MLKEM768:X25519", Served::Bare),
            [format!(
                "{unshared}the key is agreed in x25519, where X25519MLKEM768 is asked of it"
            )]
        );
        // The hybrid alone: a client without it is turned away.
        assert_eq!(
            found("X25519MLKEM768", Served::Bare),
            ["a client without the hybrid, offering x25519 alone, is refused"]
        );
        // chrony that agrees the hybrid is a change to be seen: its claim is
        // moved to the hybrid then.
        assert_eq!(
            found("X25519MLKEM768/X25519", Served::Nts),
            ["the key is agreed in X25519MLKEM768, where x25519 is asked of it"]
        );
        // chrony as GnuTLS 3.8.9 has it: X25519, and nothing asked beyond.
        assert_eq!(found("X25519", Served::Nts), Vec::<String>::new());
    }

    #[test]
    fn each_server_is_met_as_its_claim_writes_it_and_held_to_its_group() {
        for (written, served, agreed) in [
            ("page", Served::Page, "X25519MLKEM768"),
            ("bare", Served::Bare, "X25519MLKEM768"),
            ("nts", Served::Nts, "x25519"),
        ] {
            assert_eq!(Served::written(written), Some(served));
            assert_eq!(served.agreed(), agreed);
        }
        assert_eq!(Served::written("ntp"), None);
        // Told a way to meet it that is none, the checker says how it is
        // called and asks nothing.
        let told = |what: &str| {
            super::audit(&["127.0.0.1", "4460", "site.test", "-", what].map(str::to_owned))
        };
        assert_eq!(told("ntp"), std::process::ExitCode::FAILURE);
    }

    #[test]
    fn what_a_server_sends_before_its_hello_blinds_no_probe() {
        use atomos_testkit::prefaced::Prefaced;

        // OpenSSL's own server of TLS 1.3 and 1.2, behind a relay that sends
        // each client a preface first: a server of TLS 1.2 may send a
        // warning, `unrecognized_name`, or an empty `HelloRequest` before
        // its hello, and OpenSSL's client passes over either -- under TLS
        // 1.3 as under 1.2, for it knows the version only from the hello.
        let temporary = directory("prefaced");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let root = at.join("server.crt");
        let found = |preface: &[u8]| {
            let server = Server::start(at, &["-groups", "X25519MLKEM768/X25519:P-256"]);
            let relay = Prefaced::start(server.1, preface.to_vec());
            let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay.port());
            findings(at, "site.test", Some(&root), Served::Bare)
        };
        // TLS 1.2 agreed is found, and nothing else is: the hybrid read
        // from behind either.
        let warning = [21, 3, 3, 0, 2, 1, 112];
        let request = [22, 3, 3, 0, 4, 0, 0, 0, 0];
        for preface in [&warning[..], &request] {
            assert_eq!(found(preface), ["TLS 1.2 is agreed"], "{preface:?}");
        }
        // A hello behind more than the checker keeps -- 80 KiB of
        // `HelloRequest`s, which OpenSSL passes over -- is said unread, and
        // TLS 1.2 is found agreed all the same.
        let flood = [&[22, 3, 3, 0x40, 0][..], &[0; 0x4000]].concat().repeat(5);
        let unread = "TLS 1.3 is agreed, but the server's hello is not read: what the server \
                      sent ends before its hello is whole";
        assert_eq!(
            found(&flood),
            [
                unread.to_owned(),
                "TLS 1.2 is agreed".to_owned(),
                format!(
                    "a client that lists the hybrid and shares a key of x25519 alone: {unread}"
                ),
            ]
        );
    }

    #[test]
    fn a_hello_that_names_no_group_is_found_out() {
        use openssl::ssl::SslVersion;

        use super::{connected, group};
        use crate::handshake::{Offer, handshake};

        // TLS 1.2, which names its group in no hello: the handshake made for
        // it, and the group asked of it.
        let temporary = directory("unnamed");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(at, &["-tls1_2"]);
        let stream = connected(server.at()).expect("a connection");
        let met = handshake(
            stream,
            "site.test",
            &Offer {
                versions: (SslVersion::TLS1_2, SslVersion::TLS1_2),
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert_eq!(met.group, Ok(None));
        assert_eq!(
            group(&met, "X25519MLKEM768").as_deref(),
            Some("the server's hello names no group, where X25519MLKEM768 is asked of it")
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// `audit-tls <address> <port> <name> <root|-> <page|bare|nts>` (its usage).
    ///
    /// The cases: too few arguments, too many, an address, a port, a way to meet it that is
    /// none, a root held and none.
    ///
    /// Decided by: the usage, and the address and port said back where they are no address and
    /// port.
    #[test]
    fn what_audit_tls_is_told_is_read_as_its_usage_says() {
        let told = |arguments: &[&str]| {
            let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
            super::told(&arguments).map(|(at, name, root, served)| {
                (at, name.to_owned(), root.map(Path::to_path_buf), served)
            })
        };
        let usage = Err(super::USAGE.to_owned());
        assert_eq!(told(&[]), usage);
        assert_eq!(told(&["127.0.0.1", "443", "site.test", "-"]), usage);
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "-", "page", "more"]),
            usage
        );
        assert_eq!(told(&["127.0.0.1", "443", "site.test", "-", "ntp"]), usage);
        assert_eq!(
            told(&["site.test", "443", "site.test", "-", "page"]),
            Err("audit-tls: site.test:443 is no address and port".to_owned())
        );
        assert_eq!(
            told(&["127.0.0.1", "65536", "site.test", "-", "page"]),
            Err("audit-tls: 127.0.0.1:65536 is no address and port".to_owned())
        );
        let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443);
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "-", "nts"]),
            Ok((at, "site.test".to_owned(), None, Served::Nts))
        );
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "/run/root.crt", "page"]),
            Ok((
                at,
                "site.test".to_owned(),
                Some("/run/root.crt".into()),
                Served::Page
            ))
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// The checker says each finding on a line of its own and ends in success only where it
    /// found none (the module's documentation).
    ///
    /// The cases: a server that holds met bare and the same met as a page, which says no
    /// Strict-Transport-Security.
    ///
    /// Decided by: the exit status, as `findings` -- held to the server by its own tests -- has
    /// it.
    #[test]
    fn audit_tls_succeeds_where_nothing_is_found_and_fails_where_anything_is() {
        let temporary = directory("audited");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(at, &["-tls1_3", "-groups", "X25519MLKEM768/X25519:P-256"]);
        let root = at.join("server.crt").display().to_string();
        let audited = |what: &str| {
            super::audit(
                &["127.0.0.1", &server.1.to_string(), "site.test", &root, what].map(str::to_owned),
            )
        };
        assert_eq!(audited("bare"), std::process::ExitCode::SUCCESS);
        assert_eq!(audited("page"), std::process::ExitCode::FAILURE);
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// A page whose headers are not answered is a finding, said whole (the module's "a page is
    /// answered with Strict-Transport-Security").
    ///
    /// The cases: a server of TLS 1.3 that wants a client's certificate and refuses at the
    /// request.
    ///
    /// Decided by: the finding is the header read's own error, "reading the answer to /".
    #[test]
    fn a_page_that_is_not_answered_after_its_handshake_is_found_out() {
        let temporary = directory("unanswered");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(
            at,
            &[
                "-tls1_3",
                "-groups",
                "X25519MLKEM768/X25519:P-256",
                "-Verify",
                "1",
                "-CAfile",
                "server.crt",
            ],
        );
        let found = findings(
            server.at(),
            "site.test",
            Some(&at.join("server.crt")),
            Served::Page,
        );
        assert!(
            found
                .iter()
                .any(|finding| finding.starts_with("reading the answer to /: ")),
            "{found:?}"
        );
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// A client that lists the hybrid and shares X25519 alone is to be served (decision 0066,
    /// the module's documentation).
    ///
    /// The cases: a server of P-256 alone, which has neither.
    ///
    /// Decided by: the group P-256 agreed is said, and both a client of X25519 alone and one
    /// that lists the hybrid are said refused.
    #[test]
    fn a_server_of_neither_the_hybrid_nor_x25519_is_found_out_for_each_client() {
        let temporary = directory("p256");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(at, &["-tls1_3", "-groups", "P-256"]);
        let found = findings(
            server.at(),
            "site.test",
            Some(&at.join("server.crt")),
            Served::Bare,
        );
        assert_eq!(found.len(), 3, "{found:?}");
        assert_eq!(
            found[0],
            "the key is agreed in secp256r1, where X25519MLKEM768 is asked of it"
        );
        assert_eq!(
            found[1],
            "a client without the hybrid, offering x25519 alone, is refused"
        );
        assert!(
            found[2].starts_with(
                "a client that lists the hybrid and shares a key of x25519 alone is refused: \
                 no handshake: "
            ),
            "{found:?}"
        );
    }

    /// Technique: boundary. Oracle: observation.
    ///
    /// A server that shows no certificate is a finding (the module's "the certificate is for
    /// the name").
    ///
    /// The cases: a chain of none -- `OpenSSL's` own server of TLS 1.2 with anonymous
    /// Diffie-Hellman alone.
    ///
    /// Decided by: the one finding, "no certificate is shown", and no other asked of a
    /// certificate that is not there.
    #[test]
    fn a_server_that_shows_no_certificate_is_found_out() {
        use openssl::ssl::SslVersion;

        use super::{certificate as judged, connected};
        use crate::handshake::{Offer, handshake};

        let temporary = directory("anonymous");
        let at = temporary.path();
        let server = Server::start(at, &["-nocert", "-tls1_2", "-cipher", "aNULL:@SECLEVEL=0"]);
        let met = handshake(
            connected(server.at()).expect("a connection"),
            "site.test",
            &Offer {
                versions: (SslVersion::TLS1_2, SslVersion::TLS1_2),
                groups: None,
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert_eq!(met.chain, Vec::<openssl::x509::X509>::new(), "no chain");
        assert_eq!(judged(&met, "site.test"), ["no certificate is shown"]);
    }

    /// A certificate of `key`'s, signed by itself with `digest`, for
    /// `common_name` where there is one, valid from `from` days from now
    /// for a day: made in this process.
    fn made(
        key: &openssl::pkey::PKey<openssl::pkey::Private>,
        common_name: Option<&str>,
        from: u32,
        digest: openssl::hash::MessageDigest,
    ) -> openssl::x509::X509 {
        let mut name = openssl::x509::X509NameBuilder::new().expect("a name");
        name.append_entry_by_text("O", "a test's")
            .expect("an organisation");
        if let Some(common_name) = common_name {
            name.append_entry_by_text("CN", common_name)
                .expect("a common name");
        }
        let name = name.build();
        let mut built = openssl::x509::X509Builder::new().expect("a builder");
        built.set_version(2).expect("version 3");
        built.set_subject_name(&name).expect("its subject");
        built.set_issuer_name(&name).expect("its issuer");
        built.set_pubkey(key).expect("its key");
        let from_then = openssl::asn1::Asn1Time::days_from_now(from).expect("a time");
        let until = openssl::asn1::Asn1Time::days_from_now(from + 1).expect("a time");
        built.set_not_before(&from_then).expect("its start");
        built.set_not_after(&until).expect("its end");
        built.sign(key, digest).expect("signed");
        built.build()
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A certificate is within its lifetime now (the module's documentation).
    ///
    /// The cases: one that begins tomorrow and one that holds today.
    ///
    /// Decided by: the finding names the time it begins at, as the certificate says it.
    #[test]
    fn a_certificate_not_valid_yet_is_found_out_with_its_beginning() {
        use openssl::hash::MessageDigest;

        let key = openssl::pkey::PKey::generate_ed25519().expect("a key");
        let tomorrow = made(&key, Some("site.test"), 1, MessageDigest::null());
        assert_eq!(
            super::lifetime(&tomorrow),
            Some(format!(
                "the certificate is not valid before {}",
                tomorrow.not_before()
            ))
        );
        let today = made(&key, Some("site.test"), 0, MessageDigest::null());
        assert_eq!(super::lifetime(&today), None);
    }

    /// Technique: partition, boundary. Oracle: specification.
    ///
    /// A certificate's key is EC of 256 bits or more, RSA of 3072 or more, or Ed25519 or Ed448
    /// (the module's documentation).
    ///
    /// The cases: by kind of key, with EC's boundary below 256.
    ///
    /// Decided by: the documentation's classes -- Ed25519 and Ed448 hold, EC of 224 bits and
    /// DSA do not, said with the bits or the kind.
    #[test]
    fn a_certificate_s_key_is_held_to_its_kind_and_its_bits() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;

        for edwards in [PKey::generate_ed25519(), PKey::generate_ed448()] {
            let key = edwards.expect("a key");
            let shown = made(&key, Some("site.test"), 0, MessageDigest::null());
            assert_eq!(super::strength(&shown), None, "{:?}", key.id());
        }
        let p224 = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP224R1)
            .and_then(|group| openssl::ec::EcKey::generate(&group))
            .and_then(PKey::from_ec_key)
            .expect("a key of P-224");
        let shown = made(&p224, Some("site.test"), 0, MessageDigest::sha256());
        assert_eq!(
            super::strength(&shown).as_deref(),
            Some("the certificate's key is EC of 224 bits")
        );
        let dsa = openssl::dsa::Dsa::generate(2048)
            .and_then(PKey::from_dsa)
            .expect("a key of DSA");
        let shown = made(&dsa, Some("site.test"), 0, MessageDigest::sha256());
        assert_eq!(
            super::strength(&shown).as_deref(),
            Some("the certificate's key is of a kind not asked for: Id(116)"),
            "NID_dsa"
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A finding names the certificate it is of (the module's findings).
    ///
    /// The cases: a subject with a common name and one without.
    ///
    /// Decided by: the common name where there is one, "a certificate" where there is none.
    #[test]
    fn a_certificate_is_named_by_its_common_name_or_as_a_certificate() {
        use openssl::hash::MessageDigest;

        let key = openssl::pkey::PKey::generate_ed25519().expect("a key");
        let named_so = made(&key, Some("site.test"), 0, MessageDigest::null());
        assert_eq!(super::subject(&named_so), "the certificate of site.test");
        let nameless = made(&key, None, 0, MessageDigest::null());
        assert_eq!(super::subject(&nameless), "a certificate");
    }

    #[test]
    fn a_server_that_is_not_there_is_said_to_agree_to_no_tls_1_3() {
        let (_held, nobody) = listening::refusing();
        let found = findings(nobody, "site.test", None, Served::Page);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("TLS 1.3 is not agreed: "), "{found:?}");
    }

    #[test]
    fn a_server_that_takes_the_connection_and_says_nothing_fails_each_ask_in_time() {
        // Listening, and never accepting: the kernel takes the connection,
        // and nobody answers the handshake -- what a port whose packets are
        // dropped after the connection looks like. Each ask gives up after
        // its time and says it failed; none waits on, and none holds.
        let silent = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let at = match silent.local_addr().expect("its address") {
            std::net::SocketAddr::V4(at) => at,
            std::net::SocketAddr::V6(at) => panic!("{at} is no IPv4 address"),
        };
        let started = std::time::Instant::now();
        let found = findings(at, "site.test", None, Served::Page);
        assert!(
            started.elapsed() < super::WITHIN * 3,
            "given up after {:?}",
            started.elapsed()
        );
        assert!(
            found.len() == 1 && found[0].starts_with("TLS 1.3 is not agreed: "),
            "{found:?}"
        );
        drop(silent);
    }

    #[test]
    fn strict_transport_security_holds_for_a_year_at_least() {
        let head = |header: &str| format!("HTTP/1.1 200 OK\n{header}\nServer: x");
        assert_eq!(
            strict(&head("Strict-Transport-Security: max-age=31536000")),
            None
        );
        assert_eq!(
            strict(&head(
                "strict-transport-security: includeSubDomains; max-age=\"63072000\""
            )),
            None
        );
        for short in [
            "Strict-Transport-Security: max-age=86400",
            "Strict-Transport-Security: includeSubDomains",
            "Strict-Transport-Security: max-age=forever",
        ] {
            assert!(
                strict(&head(short)).is_some_and(|why| why.ends_with("not a year at least")),
                "{short}"
            );
        }
        assert_eq!(
            strict(&head("X-Strict-Transport-Security: max-age=31536000")).as_deref(),
            Some("the page says no Strict-Transport-Security")
        );
    }

    #[test]
    fn a_certificate_names_its_names_and_one_label_under_a_wildcard() {
        let temporary = directory("named");
        let at = temporary.path();
        certificate(at, &EC, "DNS:*.Office.test", &["-days", "2"]);
        let shown = openssl::x509::X509::from_pem(
            &std::fs::read(at.join("server.crt")).expect("the certificate"),
        )
        .expect("a certificate");
        assert!(named(&shown, "wiki.office.test"));
        assert!(!named(&shown, "office.test"));
        assert!(!named(&shown, "a.wiki.office.test"));
        assert!(!named(&shown, "site.test"));
    }
}
