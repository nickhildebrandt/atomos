// SPDX-License-Identifier: Apache-2.0

//! The TLS checker (Q-249): what a server of the machine's -- a site, a
//! clock's keys -- shows a client, held to atomos's narrow idea of safe
//! (docs/boot/testd.md, "A TLS server, audited"). Run by the prober inside
//! the namespace it asks from, as `audit-tls`, it says each finding on a
//! line of its own, and none where it found none. Each handshake it makes is
//! atomos-cryptography's audit ([`atomos_cryptography::tls::audit`]),
//! which offers what the policy refuses and says what each certificate
//! shown says of itself; what of it is weak is said here.
//!
//! - TLS 1.3 is agreed, and TLS 1.2, 1.1 and 1.0, each offered alone, are
//!   refused: forward secrecy and an AEAD come with 1.3, and nothing older
//!   is needed by any client atomos serves.
//! - Of TLS 1.3's suites, `TLS_AES_128_CCM_8_SHA256` is refused: its tag is
//!   eight bytes. The others are AEADs with a full tag.
//! - Of the groups a key is agreed in, `ffdhe2048` is refused: it holds 112
//!   bits, where everything else the machine chooses holds 128.
//! - A client that asks for the highest post-quantum exchange,
//!   `SecP384r1MLKEM1024`, agrees its key in it; one that offers it listed
//!   and sends the middle level's share, `X25519MLKEM768`, as atomos's clients ask
//!   a server of the world's, is served the middle level and never asked
//!   again; and one that lists the middle level but sends a share of X25519
//!   alone is asked again for the middle level's (decision 0066 as amended
//!   by D-20261227-1555-8) -- as OpenSSL names the group the session agreed.
//!   One that offers X25519 alone is refused, but where the project's
//!   declared exception for the name lets it in, which the claim says
//!   (`excepted`, D-20261227-2253-12): the prober stands on a machine of
//!   its own, whose file of exceptions is not the project's.
//!   Every server is held to it, the clock's key exchange among them:
//!   `atomos-time serve`'s is OpenSSL's, as every other server of atomos's
//!   is.
//! - A server is met as its clients meet it: the clock's key exchange with
//!   `ntske/1` offered by ALPN at every handshake, and that protocol agreed
//!   (RFC 8915 section 4).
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
use atomos_cryptography::tls::audit::{
    Algorithm, Met, Offer, Shown, SignedDigest, Version, handshake,
};
use atomos_error::said;
use atomos_http::{Error, Head as _, Limits, Response};

/// How long one connection, and each read or write on it, may take.
pub(crate) const WITHIN: Duration = Duration::from_secs(10);

/// A connection to `address`, made within [`WITHIN`] and given as long for
/// each read and write on it, which no signal ends sooner -- a stop and a
/// continue of the checker is no finding: a server that takes it and says
/// nothing fails the claim then, as one that is not there fails it at once.
pub(crate) fn connected(address: SocketAddrV4) -> Result<Uninterrupted<TcpStream>, String> {
    let stream = TcpStream::connect_timeout(&address.into(), WITHIN)
        .map_err(|error| format!("{address}: {}", said(&error)))?;
    Ok(Uninterrupted::new(stream, WITHIN))
}

/// The shortest Strict-Transport-Security a page may say: a year.
const A_YEAR: u64 = 31_536_000;

/// The versions older than TLS 1.3 a client may offer, each alone.
const OLDER: [(Version, &str); 3] = [
    (Version::Tls12, "TLS 1.2"),
    (Version::Tls11, "TLS 1.1"),
    (Version::Tls10, "TLS 1.0"),
];

/// The TLS 1.3 suites a server is to refuse.
const REFUSED_SUITES: [&str; 1] = ["TLS_AES_128_CCM_8_SHA256"];

/// The groups a server is to refuse.
const REFUSED_GROUPS: [&str; 1] = ["ffdhe2048"];

/// The highest post-quantum exchange, the hybrid of P-384 and ML-KEM-1024,
/// as IANA names it: the group a client that asks for it agrees its key in
/// with a server of atomos's (decision 0066 as amended by
/// D-20261227-1555-8).
const HIGHEST: &str = "SecP384r1MLKEM1024";

/// The middle level, the hybrid of X25519 and ML-KEM-768: the group a
/// client that sent its share alone agrees its key in, never asked again
/// for the highest.
const MIDDLE: &str = "X25519MLKEM768";

/// The groups of a client that asks for the highest level, its share sent,
/// the middle level listed after it.
const ASKING_HIGHEST: &str = "SecP384r1MLKEM1024:X25519MLKEM768";

/// The group a client without a post-quantum exchange offers alone, which
/// a server of atomos's refuses but where a declared exception lets it in.
const CLASSICAL: &str = "x25519";

/// The groups of a client that lists the middle level first and sends a
/// share of X25519 alone: a server of atomos's asks it again for the
/// middle level's share, rather than agreeing the classical key it was sent.
const LISTED_NOT_SHARED: &str = "X25519MLKEM768:*X25519";

/// The usage `audit-tls` says when it is called otherwise.
const USAGE: &str = "audit-tls: <address> <port> <name> <root|-> <page|bare|nts> <excepted|strict>";

/// What NTS's key exchange is asked for by ALPN, as ALPN's list writes it:
/// `ntske/1` after the byte of its length (RFC 8915 section 4).
const NTS_KE: &[u8] = b"\x07ntske/1";

/// What a server speaks once its handshake is made, as `audit-tls` is told
/// it by the claim that knows which server it audits: how it is met. Every
/// one is held to the hybrid (decision 0066).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Served {
    /// A site: its page's headers asked too.
    Page,
    /// Something met by its handshake alone.
    Bare,
    /// NTS's key exchange (RFC 8915 section 4), `atomos-time serve`'s: met as
    /// its clients meet it, `ntske/1` offered by ALPN, and held to agreeing
    /// it.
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

    /// What its clients ask for by ALPN, where they ask for anything.
    fn protocols(self) -> Option<&'static [u8]> {
        match self {
            Self::Nts => Some(NTS_KE),
            Self::Page | Self::Bare => None,
        }
    }
}

/// `audit-tls <address> <port> <name> <root|-> <page|bare|nts>`:
/// what the server at the address shows a client for the name, said finding
/// by finding.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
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

/// Whether the project's declared exception for the name lets a client of a
/// classical key agreement in, as the claim writes it: `excepted` or
/// `strict`. The prober that audits stands on a machine of its own, whose
/// file of exceptions is not the project's.
fn excepting(word: &str) -> Option<bool> {
    match word {
        "excepted" => Some(true),
        "strict" => Some(false),
        _ => None,
    }
}

/// What `audit-tls` is told: the server's address, the name, the root
/// where one is held, how the server is met and whether a classical client
/// is let in.
type Told<'a> = (SocketAddrV4, &'a str, Option<&'a Path>, (Served, bool));

/// What `audit-tls` is told, read ([`Told`]; the root `-` where none is
/// held) -- or what to say instead, where it is told otherwise.
fn told(arguments: &[String]) -> Result<Told<'_>, String> {
    let [address, port, name, root, what, excepted] = arguments else {
        return Err(USAGE.to_owned());
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        return Err(format!(
            "audit-tls: {address}:{port} is no address and port"
        ));
    };
    let served = Served::written(what).ok_or_else(|| USAGE.to_owned())?;
    let excepted = excepting(excepted).ok_or_else(|| USAGE.to_owned())?;
    let root = (root != "-").then(|| Path::new(root.as_str()));
    Ok((
        SocketAddrV4::new(address, port),
        name,
        root,
        (served, excepted),
    ))
}

/// Each finding of the server at `address` for `name`, trusting `root` where
/// one is held, met as what it `served` says, a classical client let in
/// where `excepted`.
fn findings(
    address: SocketAddrV4,
    name: &str,
    root: Option<&Path>,
    (served, excepted): (Served, bool),
) -> Vec<String> {
    let offered = |offer: &Offer<'_>| -> Result<Met, String> {
        let stream = connected(address)?;
        handshake(stream, name, offer).map_err(|error| said(&error))
    };
    // Every offer asks by ALPN what the server's clients ask for.
    let asked = Offer {
        protocols: served.protocols(),
        ..Offer::tls13()
    };
    let mut found = Vec::new();
    let mut met = match offered(&Offer {
        roots: root,
        ..asked
    }) {
        Ok(met) => met,
        // Nothing more is asked of a server that does not speak TLS 1.3: all
        // that follows is of what it agrees to.
        Err(why) => return vec![format!("TLS 1.3 is not agreed: {why}")],
    };
    found.extend(group(&met, MIDDLE));
    found.extend(certificate(&met, name));
    match served {
        Served::Page => found.extend(page(&mut met, name)),
        Served::Nts if met.protocol() != Some(&NTS_KE[1..]) => {
            found.push(
                "ntske/1 is not agreed by ALPN, which an NTS client asks for (RFC 8915 section 4)"
                    .to_owned(),
            );
        }
        Served::Nts | Served::Bare => {}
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
            ..asked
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
            ..asked
        })
        .is_ok()
        {
            found.push(format!("the suite {suite} is agreed"));
        }
    }
    for group in REFUSED_GROUPS {
        if offered(&Offer {
            groups: Some(group),
            ..asked
        })
        .is_ok()
        {
            found.push(format!("the group {group} is agreed"));
        }
    }
    let said = "a client that asks for the highest level";
    found.extend(
        match offered(&Offer {
            groups: Some(ASKING_HIGHEST),
            ..asked
        }) {
            Ok(met) => group(&met, HIGHEST).map(|why| format!("{said}: {why}")),
            Err(why) => Some(format!("{said} is refused: {why}")),
        },
    );
    found.extend(classical(
        offered(&Offer {
            groups: Some(CLASSICAL),
            ..asked
        })
        .is_ok(),
        excepted,
        name,
    ));
    let said = "a client that lists the middle level and shares a key of x25519 alone";
    found.extend(
        match offered(&Offer {
            groups: Some(LISTED_NOT_SHARED),
            ..asked
        }) {
            Ok(met) => group(&met, MIDDLE).map(|why| format!("{said}: {why}")),
            Err(why) => Some(format!("{said} is refused: {why}")),
        },
    );
    found
}

/// What is wrong with a client of [`CLASSICAL`] alone having been `agreed`
/// by the server of `name`, where the project's declared exception for it
/// `excepts` it or not.
fn classical(agreed: bool, excepts: bool, name: &str) -> Option<String> {
    match (agreed, excepts) {
        (true, false) => Some(format!(
            "a client offering {CLASSICAL} alone is agreed, which only a declared exception for \
             {name} allows"
        )),
        (false, true) => Some(format!(
            "a client offering {CLASSICAL} alone is refused, where the declared exception for \
             {name} lets it in"
        )),
        (true, true) | (false, false) => None,
    }
}

/// What is wrong with the group `met` agreed its key in, where it is not
/// `expected`.
fn group(met: &Met, expected: &str) -> Option<String> {
    match met.group() {
        Some(group) if group == expected => None,
        Some(group) => Some(format!(
            "the key is agreed in {group}, where {expected} is asked of it"
        )),
        None => Some(format!(
            "the key is agreed in no group, where {expected} is asked of it"
        )),
    }
}

/// What is wrong with the certificate `met` showed for `name`: not verified
/// to the root where one was held, not for the name, outside its lifetime,
/// a key too weak, a signature of SHA-1 or MD5 anywhere in what it showed.
fn certificate(met: &Met, name: &str) -> Vec<String> {
    let Some(leaf) = met.chain().first() else {
        return vec!["no certificate is shown".to_owned()];
    };
    let mut found = Vec::new();
    if let Some(Err(unverified)) = met.verified() {
        found.push(format!(
            "the certificate does not verify: {}",
            said(&unverified)
        ));
    }
    if !named(&leaf.names, name) {
        found.push(format!("the certificate is not for {name}"));
    }
    found.extend(lifetime(leaf));
    found.extend(strength(leaf));
    found.extend(met.chain().iter().filter_map(signed_weakly));
    found
}

/// Whether `names`, a certificate's DNS names, name `name`: the same, or
/// under a wildcard for one label.
fn named(names: &[String], name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    names.iter().map(|dns| dns.to_ascii_lowercase()).any(|dns| {
        dns == name
            || dns.strip_prefix("*.").is_some_and(|under| {
                name.split_once('.')
                    .is_some_and(|(label, rest)| !label.is_empty() && rest == under)
            })
    })
}

/// Why `certificate` is outside its lifetime now, where it is.
fn lifetime(certificate: &Shown) -> Option<String> {
    let lifetime = &certificate.lifetime;
    if lifetime.not_yet {
        Some(format!(
            "the certificate is not valid before {}",
            lifetime.begins
        ))
    } else if lifetime.over {
        Some(format!("the certificate ended at {}", lifetime.ends))
    } else {
        None
    }
}

/// When the certificate the server at `address` serves for `name` ends, in
/// seconds since the Unix epoch, for [`crate::horizon`] -- once it is
/// verified to `roots` and the name, within its lifetime now. The server is
/// asked in TLS 1.2 too, and in the classical groups after the hybrids, as
/// a declared exception would ask it: what is read is its certificate, and
/// nothing is sent.
pub(crate) fn ends(address: SocketAddrV4, name: &str, roots: &Path) -> Result<i64, String> {
    let stream = connected(address)?;
    let met = handshake(
        stream,
        name,
        &Offer {
            versions: (Version::Tls12, Version::Tls13),
            groups: Some(atomos_cryptography::policy::TLS_FOREIGN_TLS12.groups),
            roots: Some(roots),
            ..Offer::tls13()
        },
    )
    .map_err(|error| format!("{name} at {address}: {}", said(&error)))?;
    end_of(
        &format!("{name} at {address}"),
        met.verified()
            .map(|verified| verified.map_err(|why| said(&why))),
        met.chain(),
    )
}

/// When the first of `chain`, which `server` showed, ends, in seconds since
/// the Unix epoch -- where it `verified` to the roots asked, and only
/// there: the end of a certificate nobody trusts says nothing.
fn end_of(
    server: &str,
    verified: Option<Result<(), String>>,
    chain: &[Shown],
) -> Result<i64, String> {
    match verified {
        Some(Ok(())) => {}
        Some(Err(why)) => {
            return Err(format!(
                "{server} serves a certificate the roots do not trust: {why}"
            ));
        }
        None => return Err(format!("{server}: no roots were asked")),
    }
    // OpenSSL says a handshake verified where no certificate was shown
    // (SSL_get_verify_result(3)): no end is read of none.
    let Some(leaf) = chain.first() else {
        return Err(format!("{server} shows no certificate"));
    };
    leaf.lifetime
        .ends_at
        .ok_or_else(|| format!("{server} shows a certificate whose end OpenSSL cannot place"))
}

/// Why the key of `certificate` is too weak, where it is: EC under 256
/// bits, RSA under 3072, or a kind of key that is neither, nor Ed25519 or
/// Ed448.
fn strength(certificate: &Shown) -> Option<String> {
    let key = certificate.key.as_ref()?;
    let bits = key.bits;
    match &key.algorithm {
        Algorithm::Ec if bits >= 256 => None,
        Algorithm::Rsa if bits >= 3072 => None,
        Algorithm::Ed25519 | Algorithm::Ed448 => None,
        Algorithm::Ec => Some(format!("the certificate's key is EC of {bits} bits")),
        Algorithm::Rsa => Some(format!("the certificate's key is RSA of {bits} bits")),
        Algorithm::Other(other) => Some(format!(
            "the certificate's key is of a kind not asked for: {other}"
        )),
    }
}

/// Why `certificate` is signed weakly, where it is: with SHA-1 or MD5.
fn signed_weakly(certificate: &Shown) -> Option<String> {
    let signature = &certificate.signature;
    matches!(signature.digest, SignedDigest::Sha1 | SignedDigest::Md5).then(|| {
        format!(
            "{} is signed with {}",
            subject(certificate),
            signature.algorithm.as_deref().unwrap_or("a weak digest")
        )
    })
}

/// Who `certificate` is for, by its common name.
fn subject(certificate: &Shown) -> String {
    certificate.common_name.as_ref().map_or_else(
        || "a certificate".to_owned(),
        |name| format!("the certificate of {name}"),
    )
}

/// What a page's `/` asked of `met`'s server for `name` is found to lack,
/// where it lacks anything: a head of HTTP/1.1, or Strict-Transport-Security
/// in it.
fn page(met: &mut Met, name: &str) -> Option<String> {
    match headers(met, name) {
        Ok(head) => strict(&head),
        Err(why) => Some(why),
    }
}

/// The head of the answer `met`'s server gives a page's `/` asked for
/// `name`, read by the one reader of heads (decision 0336): the server is
/// the one under test, and may send anything -- or why there is none, said.
/// An answer in HTTP/1.0 is one in a version atomos reads none of (decision
/// 0395), and said so.
fn headers(met: &mut Met, name: &str) -> Result<Response, String> {
    let read = met.headers(name).map_err(|error| said(&error))?;
    match Response::read(&read, &Limits::STANDARD) {
        Ok(Some(whole)) => Ok(whole.head),
        Ok(None) => Err("the answer to / ended before its head".to_owned()),
        Err(Error::Version) => {
            Err("the answer to / is in a version of HTTP other than 1.1".to_owned())
        }
        Err(_) => Err("no answer to / that is HTTP".to_owned()),
    }
}

/// Why a page's headers `head` do not say Strict-Transport-Security for a
/// year at least, where they do not.
fn strict(head: &Response) -> Option<String> {
    let said = head.fields().text("strict-transport-security");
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
    use std::process::{Child, Stdio};

    use atomos_http::{Head as _, Limits, Response};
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
        let done = atomos_testkit::run::command("openssl")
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

    /// Requirement M3.150 (`tls` with `valid_for`), by OpenSSL's own server
    /// as the oracle of what a client is served: a certificate of two
    /// days, its own root, lasts a horizon of a day from now and not one of
    /// three -- said with what it has left -- and, at a given instant, to
    /// the last second it lasts and not one past it (the breaking run's);
    /// one its roots do not trust has no horizon at all; a server of TLS 1.2
    /// alone is asked as well.
    #[test]
    fn a_certificate_is_held_to_its_horizon_as_its_server_serves_it() {
        let temporary = directory("horizon");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let root = at.join("server.crt");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs()
            .cast_signed();
        let day = 86_400;
        for version in ["-tls1_3", "-tls1_2"] {
            let server = Server::start(at, &[version]);
            let held = |valid_for: i64, roots: &Path| {
                crate::horizon::held(server.at(), ("site.test", roots), valid_for, now)
            };
            let ends = held(day, &root).expect("a day lasts");
            assert!(
                (now + 2 * day - 120..=now + 2 * day + 120).contains(&ends),
                "{version}: ends {ends}, two days from {now}"
            );
            // And as the verb is called, by its words: its end where it
            // holds, failing where it does not -- from now, or from an
            // instant: the last at which it lasts, and a second past it.
            let words = |seconds: i64| -> Vec<String> {
                let address = server.at();
                [
                    address.ip().to_string(),
                    address.port().to_string(),
                    "site.test".to_owned(),
                    root.display().to_string(),
                    seconds.to_string(),
                ]
                .to_vec()
            };
            let at = |seconds: i64, instant: i64| -> Vec<String> {
                let mut words = words(seconds);
                words.extend(["--at".to_owned(), instant.to_string()]);
                words
            };
            assert_eq!(crate::horizon::asked(&words(day)), Ok(ends), "{version}");
            assert_eq!(crate::horizon::asked(&at(day, ends - day)), Ok(ends));
            assert_eq!(
                crate::horizon::asked(&at(day, ends - day + 1)),
                Err("the certificate ends in 23h 59min 59s, within its horizon of 1d".to_owned())
            );
            assert_eq!(
                format!("{:?}", crate::horizon::verb(&words(day))),
                format!("{:?}", std::process::ExitCode::SUCCESS)
            );
            assert_eq!(
                format!("{:?}", crate::horizon::verb(&words(3 * day))),
                format!("{:?}", std::process::ExitCode::FAILURE)
            );
            let why = held(3 * day, &root).expect_err("two days are no three");
            assert!(
                why.starts_with("the certificate ends in 1d 23h")
                    || why.starts_with("the certificate ends in 2d"),
                "{version}: {why}"
            );
            let other = directory("horizon-other");
            certificate(other.path(), &EC, "DNS:site.test", &["-days", "2"]);
            let why = held(day, &other.path().join("server.crt"))
                .expect_err("a root that signed nothing it serves");
            assert!(
                why.contains("serves a certificate the roots do not trust"),
                "{version}: {why}"
            );
        }
    }

    /// Equivalence partition of what a handshake met, the oracle
    /// `SSL_get_verify_result(3)`: no end is read where the chain did not
    /// verify, where no roots were asked, or where OpenSSL says it verified
    /// with no certificate shown; of the first shown, its end is read as
    /// OpenSSL places it, and none where OpenSSL cannot; and a server that
    /// ends the connection before any handshake fails it, said with the
    /// server.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_certificate_s_end_is_read_only_of_one_verified_and_shown() {
        let server = "site.test at 192.0.2.1:443";
        assert_eq!(
            super::end_of(
                server,
                Some(Err("unable to get local issuer".to_owned())),
                &[]
            ),
            Err(format!(
                "{server} serves a certificate the roots do not trust: unable to get local issuer"
            ))
        );
        assert_eq!(
            super::end_of(server, None, &[]),
            Err(format!("{server}: no roots were asked"))
        );
        assert_eq!(
            super::end_of(server, Some(Ok(())), &[]),
            Err(format!("{server} shows no certificate"))
        );
        let shown = sound();
        assert_eq!(
            super::end_of(server, Some(Ok(())), std::slice::from_ref(&shown)),
            Ok(4_070_908_800)
        );
        let unplaced = atomos_cryptography::tls::audit::Shown {
            lifetime: atomos_cryptography::tls::audit::Lifetime {
                ends_at: None,
                ..shown.lifetime.clone()
            },
            ..shown
        };
        assert_eq!(
            super::end_of(server, Some(Ok(())), &[unplaced]),
            Err(format!(
                "{server} shows a certificate whose end OpenSSL cannot place"
            ))
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port of its own");
        let Ok(std::net::SocketAddr::V4(at)) = listener.local_addr() else {
            panic!("an IPv4 address");
        };
        let closing = std::thread::spawn(move || drop(listener.accept()));
        // Roots that load, so that what fails is the handshake the server
        // ended, never the client's own making.
        let temporary = directory("ended");
        certificate(temporary.path(), &EC, "DNS:site.test", &["-days", "2"]);
        let why = super::ends(at, "site.test", &temporary.path().join("server.crt"))
            .expect_err("no handshake");
        assert!(
            why.starts_with(&format!("site.test at {at}: no handshake: ")),
            "{why}"
        );
        closing.join().expect("closed");
    }

    #[test]
    fn a_server_of_tls_1_3_alone_with_a_certificate_for_its_name_holds() {
        let temporary = directory("holds");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        // OpenSSL's own server takes ffdhe2048 and X25519 unless told
        // otherwise: told atomos's groups for serving, the two hybrids in
        // one tuple (OpenSSL 3.5), the share a client sent taken.
        let server = Server::start(at, &["-tls1_3", "-groups", SERVING]);
        // Its certificate its own root.
        let root = at.join("server.crt");
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), (Served::Bare, false)),
            Vec::<String>::new()
        );
        // Unrooted, the same: what the prober does not hold is not asked.
        assert_eq!(
            findings(server.at(), "site.test", None, (Served::Bare, false)),
            Vec::<String>::new()
        );
        // As a page, its headers are asked: `s_server -www` answers in
        // HTTP/1.0 (`HTTP/1.0 200 ok`), which is read as none of 1.1.
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), (Served::Page, false)),
            ["the answer to / is in a version of HTTP other than 1.1"]
        );
        // Asked for another name.
        let other = findings(
            server.at(),
            "other.test",
            Some(&root),
            (Served::Bare, false),
        );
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
                "X25519MLKEM768:X25519:ffdhe2048",
            ],
        );
        let found = findings(
            server.at(),
            "site.test",
            Some(&at.join("server.crt")),
            (Served::Bare, false),
        );
        for expected in [
            "the certificate's key is RSA of 2048 bits",
            "the certificate of site.test is signed with sha1WithRSAEncryption",
            "the certificate ended at Jan  1 00:00:00 2020 GMT",
            "TLS 1.2 is agreed",
            "the suite TLS_AES_128_CCM_8_SHA256 is agreed",
            "the group ffdhe2048 is agreed",
            "a client offering x25519 alone is agreed, which only a declared exception for \
             site.test allows",
        ] {
            assert!(
                found.contains(&expected.to_owned()),
                "{expected:?} in {found:?}"
            );
        }
    }

    /// The groups a server of atomos's serves the outside in, as OpenSSL's
    /// server is told them.
    const SERVING: &str = atomos_cryptography::policy::TLS_SERVING.groups;

    /// Requirement: a server is held to D-20261227-1555-8 -- the highest
    /// level to a client that asks for it, the middle level to one that
    /// sent its share alone, never sent back, a classical client refused.
    /// Technique: equivalence partitions of OpenSSL's server, each told
    /// groups that break one of it. Oracle: the group OpenSSL says the
    /// session agreed.
    #[test]
    fn a_server_that_serves_the_levels_otherwise_is_found_out() {
        let temporary = directory("hybrid");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let root = at.join("server.crt");
        let found = |groups: &str| {
            let server = Server::start(at, &["-tls1_3", "-groups", groups]);
            findings(server.at(), "site.test", Some(&root), (Served::Bare, false))
        };
        assert_eq!(found(SERVING), Vec::<String>::new());
        // The middle level alone: a client that asks for the highest does
        // not get it.
        assert_eq!(
            found("X25519MLKEM768"),
            [
                "a client that asks for the highest level: the key is agreed in X25519MLKEM768, \
                 where SecP384r1MLKEM1024 is asked of it"
            ]
        );
        // The highest preferred in a tuple of its own: a visitor that sent
        // the middle level's share is sent back for the highest.
        assert_eq!(
            found("SecP384r1MLKEM1024/X25519MLKEM768"),
            ["the key is agreed in SecP384r1MLKEM1024, where X25519MLKEM768 is asked of it"]
        );
        // X25519 beside the hybrids, in their tuple: a classical client is
        // served, and one that lists the middle level but shares X25519
        // gets X25519.
        assert_eq!(
            found("SecP384r1MLKEM1024:X25519MLKEM768:X25519"),
            [
                "a client offering x25519 alone is agreed, which only a declared exception for \
                 site.test allows",
                "a client that lists the middle level and shares a key of x25519 alone: the key \
                 is agreed in x25519, where X25519MLKEM768 is asked of it",
            ]
        );
        // Where the project's exception lets a classical client in, the
        // refusal of one is the finding.
        assert_eq!(super::classical(true, true, "site.test"), None);
        assert_eq!(
            super::classical(false, true, "site.test").as_deref(),
            Some(
                "a client offering x25519 alone is refused, where the declared exception for \
                 site.test lets it in"
            )
        );
    }

    #[test]
    fn the_clock_s_key_exchange_is_met_with_ntske_1_and_held_to_agreeing_it() {
        // `atomos-time serve`'s key exchange, as OpenSSL's server stands for
        // it: TLS 1.3, atomos's groups for serving, `ntske/1` agreed by ALPN
        // (RFC 8915 section 4) -- held to all of it, and found nothing.
        let temporary = directory("nts");
        let at = temporary.path();
        certificate(at, &EC, "DNS:clock.test", &["-days", "2"]);
        let root = at.join("server.crt");
        let found = |alpn: &[&str]| {
            let server = Server::start(at, &[&["-tls1_3", "-groups", SERVING], alpn].concat());
            findings(server.at(), "clock.test", Some(&root), (Served::Nts, false))
        };
        assert_eq!(found(&["-alpn", "ntske/1"]), Vec::<String>::new());
        // A server that speaks no protocol by ALPN: it completes the
        // handshake, and agrees none.
        assert_eq!(
            found(&[]),
            ["ntske/1 is not agreed by ALPN, which an NTS client asks for (RFC 8915 section 4)"]
        );
        // A server of another protocol: OpenSSL's refuses a client that
        // offers only `ntske/1` with the fatal `no_application_protocol`
        // (RFC 7301 section 3.2), measured on 2026-12-22.
        let refused = found(&["-alpn", "http/1.1"]);
        assert!(
            matches!(&refused[..], [one] if one.starts_with("TLS 1.3 is not agreed: ")
                && one.contains("no application protocol")),
            "{refused:?}"
        );
    }

    #[test]
    fn each_server_is_met_as_its_claim_writes_it() {
        for (written, served, protocols) in [
            ("page", Served::Page, None),
            ("bare", Served::Bare, None),
            ("nts", Served::Nts, Some(&b"\x07ntske/1"[..])),
        ] {
            assert_eq!(Served::written(written), Some(served));
            assert_eq!(served.protocols(), protocols);
        }
        assert_eq!(Served::written("ntp"), None);
        // And let a classical client in as the claim says the project's
        // declared exception does.
        assert_eq!(super::excepting("excepted"), Some(true));
        assert_eq!(super::excepting("strict"), Some(false));
        assert_eq!(super::excepting("lenient"), None);
        // Told a way to meet it that is none, the checker says how it is
        // called and asks nothing.
        let told = |what: &str, excepted: &str| {
            super::audit(
                &["127.0.0.1", "4460", "site.test", "-", what, excepted].map(str::to_owned),
            )
        };
        assert_eq!(told("ntp", "strict"), std::process::ExitCode::FAILURE);
        assert_eq!(told("nts", "lenient"), std::process::ExitCode::FAILURE);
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
            // X25519 after the hybrids, in a tuple of its own, for TLS 1.2.
            let server =
                Server::start(at, &["-groups", "SecP384r1MLKEM1024:X25519MLKEM768/X25519"]);
            let relay = Prefaced::start(server.1, preface.to_vec());
            let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay.port());
            findings(at, "site.test", Some(&root), (Served::Bare, false))
        };
        // TLS 1.2 agreed is found, and the classical group it agrees in,
        // and nothing else is: the hybrids agreed from behind either, and
        // from behind 80 KiB of `HelloRequest`s, which OpenSSL passes over
        // too.
        let warning = [21, 3, 3, 0, 2, 1, 112];
        let request = [22, 3, 3, 0, 4, 0, 0, 0, 0];
        let flood = [&[22, 3, 3, 0x40, 0][..], &[0; 0x4000]].concat().repeat(5);
        for preface in [&warning[..], &request, &flood] {
            assert_eq!(
                found(preface),
                [
                    "TLS 1.2 is agreed",
                    "a client offering x25519 alone is agreed, which only a declared exception \
                     for site.test allows"
                ],
                "{:?}",
                &preface[..9]
            );
        }
    }

    #[test]
    fn a_key_agreed_in_another_group_or_in_none_is_found_out() {
        use atomos_cryptography::tls::audit::{Offer, Version, handshake};

        use super::{connected, group};

        // TLS 1.2: by an ephemeral exchange in a curve, and by RSA's key
        // transport, in no group (RFC 5246 7.4.7) -- each handshake made,
        // and the hybrid asked of it.
        for (key, more, said) in [
            (
                &EC[..],
                &["-tls1_2"][..],
                "the key is agreed in x25519, where X25519MLKEM768 is asked of it",
            ),
            (
                &["-newkey", "rsa:2048"][..],
                &["-tls1_2", "-cipher", "AES256-GCM-SHA384"][..],
                "the key is agreed in no group, where X25519MLKEM768 is asked of it",
            ),
        ] {
            let temporary = directory("unnamed");
            let at = temporary.path();
            certificate(at, key, "DNS:site.test", &["-days", "2"]);
            let server = Server::start(at, more);
            let stream = connected(server.at()).expect("a connection");
            let met = handshake(
                stream,
                "site.test",
                &Offer {
                    versions: (Version::Tls12, Version::Tls12),
                    // TLS 1.2's exchange is in a classical curve alone;
                    // P-256 listed after it, the curve of the certificate's
                    // ECDSA key, which a server signs in only where the
                    // client lists it (RFC 8422 5.1).
                    groups: Some("X25519:P-256"),
                    ..Offer::tls13()
                },
            )
            .expect("a handshake");
            assert_eq!(group(&met, "X25519MLKEM768").as_deref(), Some(said));
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// `audit-tls <address> <port> <name> <root|-> <page|bare|nts> <excepted|strict>` (its
    /// usage).
    ///
    /// The cases: too few arguments, too many, an address, a port, a way to meet it that is
    /// none, an exception that is none, a root held and none, excepted and strict.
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
        assert_eq!(told(&["127.0.0.1", "443", "site.test", "-", "page"]), usage);
        assert_eq!(
            told(&[
                "127.0.0.1",
                "443",
                "site.test",
                "-",
                "page",
                "strict",
                "more"
            ]),
            usage
        );
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "-", "ntp", "strict"]),
            usage
        );
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "-", "page", "lenient"]),
            usage
        );
        assert_eq!(
            told(&["site.test", "443", "site.test", "-", "page", "strict"]),
            Err("audit-tls: site.test:443 is no address and port".to_owned())
        );
        assert_eq!(
            told(&["127.0.0.1", "65536", "site.test", "-", "page", "strict"]),
            Err("audit-tls: 127.0.0.1:65536 is no address and port".to_owned())
        );
        let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443);
        assert_eq!(
            told(&["127.0.0.1", "443", "site.test", "-", "nts", "strict"]),
            Ok((at, "site.test".to_owned(), None, (Served::Nts, false)))
        );
        assert_eq!(
            told(&[
                "127.0.0.1",
                "443",
                "site.test",
                "/run/root.crt",
                "page",
                "excepted"
            ]),
            Ok((
                at,
                "site.test".to_owned(),
                Some("/run/root.crt".into()),
                (Served::Page, true)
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
        let server = Server::start(at, &["-tls1_3", "-groups", SERVING]);
        let root = at.join("server.crt").display().to_string();
        let audited = |what: &str| {
            super::audit(
                &[
                    "127.0.0.1",
                    &server.1.to_string(),
                    "site.test",
                    &root,
                    what,
                    "strict",
                ]
                .map(str::to_owned),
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
            (Served::Page, false),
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
    /// A client that lists the middle level and shares X25519 alone is to be asked again for the
    /// middle level's share (decision 0066 as amended by D-20261227-1555-8, the module's
    /// documentation).
    ///
    /// The cases: a server of the highest level alone, which has neither the middle level nor
    /// X25519.
    ///
    /// Decided by: the group the highest level agreed is said where the middle level is asked,
    /// and the client that lists the middle level is said refused; the classical client's
    /// refusal is no finding where no exception lets it in.
    #[test]
    fn a_server_of_neither_the_middle_level_nor_x25519_is_found_out_for_each_client() {
        let temporary = directory("highest");
        let at = temporary.path();
        certificate(at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(at, &["-tls1_3", "-groups", "SecP384r1MLKEM1024"]);
        let found = findings(
            server.at(),
            "site.test",
            Some(&at.join("server.crt")),
            (Served::Bare, false),
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(
            found[0],
            "the key is agreed in SecP384r1MLKEM1024, where X25519MLKEM768 is asked of it"
        );
        assert!(
            found[1].starts_with(
                "a client that lists the middle level and shares a key of x25519 alone is \
                 refused: no handshake: "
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
        use atomos_cryptography::tls::audit::{Offer, Version, handshake};

        use super::{certificate as judged, connected};

        let temporary = directory("anonymous");
        let at = temporary.path();
        let server = Server::start(at, &["-nocert", "-tls1_2", "-cipher", "aNULL:@SECLEVEL=0"]);
        let met = handshake(
            connected(server.at()).expect("a connection"),
            "site.test",
            &Offer {
                versions: (Version::Tls12, Version::Tls12),
                groups: None,
                ..Offer::tls13()
            },
        )
        .expect("a handshake");
        assert!(met.chain().is_empty(), "no chain");
        assert_eq!(judged(&met, "site.test"), ["no certificate is shown"]);
    }

    #[test]
    fn a_server_that_is_not_there_is_said_to_agree_to_no_tls_1_3() {
        let (_held, nobody) = listening::refusing();
        let found = findings(nobody, "site.test", None, (Served::Page, false));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("TLS 1.3 is not agreed: "), "{found:?}");
        // And as `audit-tls` is told it, which says the finding and fails.
        let (address, port) = (nobody.ip().to_string(), nobody.port().to_string());
        assert_eq!(
            super::audit(
                &[
                    address.as_str(),
                    port.as_str(),
                    "site.test",
                    "-",
                    "page",
                    "excepted"
                ]
                .map(str::to_owned)
            ),
            std::process::ExitCode::FAILURE
        );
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
        let found = findings(at, "site.test", None, (Served::Page, false));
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
        let head = |header: &str| {
            Response::read(
                format!("HTTP/1.1 200 OK\r\n{header}\r\nServer: x\r\n\r\n").as_bytes(),
                &Limits::STANDARD,
            )
            .expect("a head")
            .expect("whole")
            .head
        };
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
        use atomos_cryptography::tls::audit::{Offer, handshake};

        use super::connected;

        // The names as the handshake reads them of what the server shows.
        let temporary = directory("named");
        let at = temporary.path();
        certificate(at, &EC, "DNS:*.Office.test", &["-days", "2"]);
        let server = Server::start(at, &[]);
        let met = handshake(
            connected(server.at()).expect("a connection"),
            "wiki.office.test",
            &Offer::tls13(),
        )
        .expect("a handshake");
        let names = &met.chain()[0].names;
        assert!(named(names, "wiki.office.test"));
        assert!(!named(names, "office.test"));
        assert!(!named(names, "a.wiki.office.test"));
        assert!(!named(names, ".office.test"));
        assert!(!named(names, "site.test"));
    }

    /// A certificate as a server of today shows it, of which the checker
    /// has nothing to say.
    fn sound() -> atomos_cryptography::tls::audit::Shown {
        use atomos_cryptography::tls::audit::{
            Algorithm, Key, Lifetime, Shown, Signature, SignedDigest,
        };

        Shown {
            names: vec!["site.test".to_owned()],
            common_name: Some("site.test".to_owned()),
            lifetime: Lifetime {
                begins: "Jan  1 00:00:00 2026 GMT".to_owned(),
                ends: "Jan  1 00:00:00 2099 GMT".to_owned(),
                ends_at: Some(4_070_908_800),
                not_yet: false,
                over: false,
            },
            key: Some(Key {
                algorithm: Algorithm::Ec,
                bits: 384,
            }),
            signature: Signature {
                algorithm: Some("ecdsa-with-SHA384".to_owned()),
                digest: SignedDigest::Other,
            },
        }
    }

    #[test]
    fn each_kind_of_key_is_judged_by_its_size() {
        use atomos_cryptography::tls::audit::{Algorithm, Key, Shown};

        use super::{lifetime, signed_weakly, strength, subject};

        let good = sound();
        assert_eq!(
            (lifetime(&good), strength(&good), signed_weakly(&good)),
            (None, None, None)
        );
        assert_eq!(subject(&good), "the certificate of site.test");
        // Each kind of key at its bound, and under it.
        for (kind, bits, said) in [
            (Algorithm::Ec, 256, None),
            (
                Algorithm::Ec,
                224,
                Some("the certificate's key is EC of 224 bits"),
            ),
            (Algorithm::Rsa, 3072, None),
            (
                Algorithm::Rsa,
                2048,
                Some("the certificate's key is RSA of 2048 bits"),
            ),
            (Algorithm::Ed25519, 256, None),
            (Algorithm::Ed448, 456, None),
            (
                Algorithm::Other("RSASSA-PSS".to_owned()),
                4096,
                Some("the certificate's key is of a kind not asked for: RSASSA-PSS"),
            ),
        ] {
            let shown = Shown {
                key: Some(Key {
                    algorithm: kind,
                    bits,
                }),
                ..good.clone()
            };
            assert_eq!(strength(&shown).as_deref(), said, "{:?}", shown.key);
        }
        // A key OpenSSL did not read is no finding of its strength.
        assert_eq!(
            strength(&Shown {
                key: None,
                ..good.clone()
            }),
            None
        );
    }

    #[test]
    fn a_lifetime_and_a_signature_are_judged_in_the_checker_s_words() {
        use atomos_cryptography::tls::audit::{Lifetime, Shown, Signature, SignedDigest};

        use super::{lifetime, signed_weakly};

        let good = sound();
        // Not yet valid, and over.
        let early = Shown {
            lifetime: Lifetime {
                not_yet: true,
                ..good.lifetime.clone()
            },
            ..good.clone()
        };
        assert_eq!(
            lifetime(&early).as_deref(),
            Some("the certificate is not valid before Jan  1 00:00:00 2026 GMT")
        );
        let ended = Shown {
            lifetime: Lifetime {
                over: true,
                ..good.lifetime.clone()
            },
            ..good.clone()
        };
        assert_eq!(
            lifetime(&ended).as_deref(),
            Some("the certificate ended at Jan  1 00:00:00 2099 GMT")
        );
        // Signed with MD5 by a certificate of no common name, under an
        // algorithm OpenSSL names not.
        let unnamed = Shown {
            common_name: None,
            signature: Signature {
                algorithm: None,
                digest: SignedDigest::Md5,
            },
            ..good.clone()
        };
        assert_eq!(
            signed_weakly(&unnamed).as_deref(),
            Some("a certificate is signed with a weak digest")
        );
        let sha1 = Shown {
            signature: Signature {
                algorithm: Some("sha1WithRSAEncryption".to_owned()),
                digest: SignedDigest::Sha1,
            },
            ..good
        };
        assert_eq!(
            signed_weakly(&sha1).as_deref(),
            Some("the certificate of site.test is signed with sha1WithRSAEncryption")
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_page_is_judged_by_its_head_of_http_1_1_and_what_it_says() {
        use std::io::{Read as _, Write as _};

        use atomos_cryptography::tls::Server;
        use atomos_cryptography::tls::audit::{Offer, handshake};

        use super::{connected, page};

        // A server of the policy's own, which answers the request with
        // `answer` and closes: a banner of SSH's, a head with a line feed
        // alone, a head cut short, a head of HTTP/1.0, and heads of HTTP/1.1
        // without Strict-Transport-Security and with it for a year.
        for (answer, said) in [
            (
                &b"SSH-2.0-OpenSSH_9.9\r\n\r\n"[..],
                Some("no answer to / that is HTTP"),
            ),
            (
                b"HTTP/1.1 200 OK\nServer: x\n\n",
                Some("no answer to / that is HTTP"),
            ),
            (
                b"HTTP/1.1 200 OK\r\n",
                Some("the answer to / ended before its head"),
            ),
            (
                b"HTTP/1.0 200 ok\r\nContent-type: text/html\r\n\r\n",
                Some("the answer to / is in a version of HTTP other than 1.1"),
            ),
            (
                b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n",
                Some("the page says no Strict-Transport-Security"),
            ),
            (
                b"HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=31536000\r\n\r\n",
                None,
            ),
        ] {
            let server = Server::self_certified("site.test").expect("a server");
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
            let port = listener.local_addr().expect("its address").port();
            let at = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
            let serving = std::thread::spawn(move || {
                let (stream, _) = listener.accept().expect("a client");
                let mut tls = server.accept(stream).expect("a handshake");
                let mut request = [0_u8; 16];
                tls.read_exact(&mut request).expect("the request begins");
                tls.write_all(answer).expect("written");
                tls.close();
            });
            let mut met = handshake(
                connected(at).expect("a connection"),
                "site.test",
                &Offer::tls13(),
            )
            .expect("a handshake");
            assert_eq!(page(&mut met, "site.test").as_deref(), said, "{answer:?}");
            serving.join().expect("the server ends");
        }
    }
}
