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
//! - The certificate is for the name, within its lifetime now, and chains
//!   to the root its clients trust, where the prober holds it; its key is EC
//!   of 256 bits or more, RSA of 3072 or more, or Ed25519 or Ed448; nothing
//!   shown is signed with SHA-1 or MD5.
//! - A page is answered with Strict-Transport-Security, a year at least.
//! - PostgreSQL is met as its direct TLS asks (Q-264): every handshake names
//!   its protocol, `postgresql`.
//!
//! Not asked: whether a certificate was revoked -- no CA atomos uses for a
//! machine's server writes where to ask, and its certificates live hours or
//! days -- SSL 3 and 2, which Debian's OpenSSL cannot offer, and the keys of
//! the CA's own chain, which are the CA's choice.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use atomos_https::tls::{Met, Offer, handshake, headers};
use openssl::asn1::Asn1Time;
use openssl::nid::Nid;
use openssl::pkey::Id;
use openssl::ssl::SslVersion;
use openssl::x509::{X509, X509Ref};

/// How long one connection, and each read or write on it, may take.
const WITHIN: Duration = Duration::from_secs(10);

/// A connection to `address`, made within [`WITHIN`] and given as long for
/// each read and write on it: a server that takes it and says nothing fails
/// the claim then, as one that is not there fails it at once.
fn connected(address: SocketAddrV4) -> Result<TcpStream, String> {
    let stream = TcpStream::connect_timeout(&address.into(), WITHIN)
        .map_err(|error| format!("{address}: {error}"))?;
    stream
        .set_read_timeout(Some(WITHIN))
        .and_then(|()| stream.set_write_timeout(Some(WITHIN)))
        .map_err(|error| format!("{address}: {error}"))?;
    Ok(stream)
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

/// `audit-tls <address> <port> <name> <root|-> <page|bare|postgresql>`: what
/// the server at the address shows a client for the name, said finding by
/// finding.
pub(crate) fn audit(arguments: &[String]) -> ExitCode {
    let [address, port, name, root, what] = arguments else {
        eprintln!("audit-tls: <address> <port> <name> <root|-> <page|bare|postgresql>");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("audit-tls: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    let root = (root != "-").then(|| Path::new(root.as_str()));
    let protocol = (what == "postgresql").then_some("postgresql");
    let found = findings(
        SocketAddrV4::new(address, port),
        name,
        root,
        (what == "page", protocol),
    );
    for finding in &found {
        println!("{finding}");
    }
    if found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `refused-tls <address> <port> <name>`: whether the server at the address,
/// asked for `name` by a client that shows no certificate, refuses it as one
/// that asks for a certificate does (Q-180): the handshake made, and the
/// first request answered with TLS's alert that a certificate is required.
/// Said, where it is not.
pub(crate) fn refused(arguments: &[String]) -> ExitCode {
    let [address, port, name] = arguments else {
        eprintln!("refused-tls: <address> <port> <name>");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("refused-tls: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    match without_a_certificate(SocketAddrV4::new(address, port), name) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// `refused-postgres <address> <port> <name> <role> <database>`: whether
/// PostgreSQL at the address, met over its direct TLS for `name` by a
/// client that shows no certificate, refuses its start for the database as
/// the role (Q-264): the handshake made, and the start answered with an
/// error of PostgreSQL's class 28 -- who a client is -- that names its
/// certificate. Said, where it is not.
pub(crate) fn refused_postgres(arguments: &[String]) -> ExitCode {
    let [address, port, name, role, database] = arguments else {
        eprintln!("refused-postgres: <address> <port> <name> <role> <database>");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("refused-postgres: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    match a_stranger_to_postgresql(SocketAddrV4::new(address, port), name, (role, database)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Whether PostgreSQL at `address`, met for `name` without a certificate,
/// refuses the start of `role` for `database` -- and if not, what it did.
fn a_stranger_to_postgresql(
    address: SocketAddrV4,
    name: &str,
    (role, database): (&str, &str),
) -> Result<(), String> {
    use std::io::Write as _;

    let stream = connected(address)?;
    let mut met = handshake(
        stream,
        name,
        &Offer {
            protocol: Some("postgresql"),
            ..Offer::tls13()
        },
    )
    .map_err(|why| format!("TLS 1.3 is not agreed: {why}"))?;
    met.stream
        .write_all(&startup(role, database))
        .map_err(|error| format!("the start was not sent: {error}"))?;
    let (kind, body) = message(&mut met.stream)?;
    refusal(kind, &body)
}

/// One of PostgreSQL's messages, read from `stream`: its kind, its length --
/// itself among it -- and the rest.
fn message(stream: &mut impl std::io::Read) -> Result<(u8, Vec<u8>), String> {
    let mut head = [0_u8; 5];
    stream
        .read_exact(&mut head)
        .map_err(|error| format!("nothing more was answered: {error}"))?;
    let length = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
    let length = usize::try_from(length.saturating_sub(4))
        .ok()
        .filter(|length| *length <= ANSWERED_AT_MOST)
        .ok_or_else(|| format!("an answer of {length} bytes, which is none of PostgreSQL's"))?;
    let mut body = vec![0_u8; length];
    stream
        .read_exact(&mut body)
        .map_err(|error| format!("the answer was cut short: {error}"))?;
    Ok((head[0], body))
}

/// `connects-postgres <address> <port> <name> <role> <database> <root>
/// <certificate> <key>`: whether PostgreSQL at the address, met over its
/// direct TLS with the client's certificate and key, shows a certificate
/// for `name` that chains to `root`, and lets the client into the database
/// as the role (Q-264): asked who it is, it says the role. Said, where not.
pub(crate) fn connects_postgres(arguments: &[String]) -> ExitCode {
    let [address, port, name, role, database, root, certificate, key] = arguments else {
        eprintln!(
            "connects-postgres: <address> <port> <name> <role> <database> <root> <certificate> \
             <key>"
        );
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("connects-postgres: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    let identity = (Path::new(certificate.as_str()), Path::new(key.as_str()));
    match let_in(
        SocketAddrV4::new(address, port),
        (name, Path::new(root.as_str())),
        (role, database),
        identity,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Whether PostgreSQL at `address`, its certificate for `name` held to
/// `root`, lets the client of `identity` into `database` as `role` -- and
/// if not, why.
fn let_in(
    address: SocketAddrV4,
    (name, root): (&str, &Path),
    (role, database): (&str, &str),
    identity: (&Path, &Path),
) -> Result<(), String> {
    use std::io::Write as _;

    let stream = connected(address)?;
    let mut met = handshake(
        stream,
        name,
        &Offer {
            protocol: Some("postgresql"),
            roots: Some(root),
            identity: Some(identity),
            ..Offer::tls13()
        },
    )
    .map_err(|why| format!("TLS 1.3 is not agreed: {why}"))?;
    match met.verified.take() {
        Some(Ok(())) => {}
        Some(Err(why)) => return Err(format!("the server's certificate does not verify: {why}")),
        None => return Err("the server's certificate was not verified".to_owned()),
    }
    met.stream
        .write_all(&startup(role, database))
        .map_err(|error| format!("the start was not sent: {error}"))?;
    ready(&mut met.stream, "the start")?;
    let mut asked = b"Q".to_vec();
    let statement = b"select session_user\0";
    asked.extend_from_slice(
        &u32::try_from(statement.len() + 4)
            .unwrap_or(0)
            .to_be_bytes(),
    );
    asked.extend_from_slice(statement);
    met.stream
        .write_all(&asked)
        .map_err(|error| format!("the question was not sent: {error}"))?;
    let rows = ready(&mut met.stream, "the question")?;
    match rows.as_slice() {
        [only] if only == role => Ok(()),
        _ => Err(format!(
            "let in, and said to be {rows:?} rather than {role}"
        )),
    }
}

/// What PostgreSQL answers on `stream` until it is ready for the next
/// question, after `what`: the first field of each row -- an error, or an
/// authentication other than none asked, said as why it is not ready.
fn ready(stream: &mut impl std::io::Read, what: &str) -> Result<Vec<String>, String> {
    let mut rows = Vec::new();
    loop {
        let (kind, body) = message(stream).map_err(|why| format!("after {what}: {why}"))?;
        match kind {
            b'Z' => return Ok(rows),
            b'R' if body.get(..4) == Some(&[0, 0, 0, 0]) => {}
            b'R' | b'E' => {
                return Err(match refusal(kind, &body) {
                    // A refusal for want of a certificate, which it showed.
                    Ok(()) => format!("refused {what}, its certificate not taken"),
                    Err(why) => format!("{what}: {why}"),
                });
            }
            // A row: how many fields, then each field's length and bytes.
            b'D' => {
                let field = body
                    .get(2..6)
                    .and_then(|length| <[u8; 4]>::try_from(length).ok())
                    .map(u32::from_be_bytes)
                    .and_then(|length| usize::try_from(length).ok())
                    .and_then(|length| body.get(6..6 + length))
                    .ok_or_else(|| format!("after {what}: a row of no field"))?;
                rows.push(String::from_utf8_lossy(field).into_owned());
            }
            _ => {}
        }
    }
}

/// The most of one answer that is read: PostgreSQL's refusal is a line or
/// two.
const ANSWERED_AT_MOST: usize = 64 * 1024;

/// A client's start (PostgreSQL's protocol 3.0): its length, the version,
/// and who it is and what it asks for, each a name and a value ended by a
/// zero, the whole ended by one more.
fn startup(role: &str, database: &str) -> Vec<u8> {
    let mut asked = 196_608_u32.to_be_bytes().to_vec();
    for (key, value) in [("user", role), ("database", database)] {
        asked.extend_from_slice(key.as_bytes());
        asked.push(0);
        asked.extend_from_slice(value.as_bytes());
        asked.push(0);
    }
    asked.push(0);
    let length = u32::try_from(asked.len() + 4).unwrap_or(u32::MAX);
    let mut out = length.to_be_bytes().to_vec();
    out.extend(asked);
    out
}

/// Whether the answer of kind `kind` with `body` refuses a client for want
/// of a certificate: an error (`E`) of class 28 whose message names one --
/// and if not, what it was.
fn refusal(kind: u8, body: &[u8]) -> Result<(), String> {
    match kind {
        b'E' => {
            let (mut code, mut message) = (String::new(), String::new());
            // Fields, each its kind in a byte and its text ended by a zero,
            // the whole ended by one more.
            for field in body.split(|byte| *byte == 0) {
                let Some((which, text)) = field.split_first() else {
                    break;
                };
                let text = String::from_utf8_lossy(text).into_owned();
                match which {
                    b'C' => code = text,
                    b'M' => message = text,
                    _ => {}
                }
            }
            if code.starts_with("28") && message.contains("certificate") {
                Ok(())
            } else {
                Err(format!(
                    "refused, but not for want of a certificate: {code} {message}"
                ))
            }
        }
        // Authentication: zero is the client let in, anything else asks it
        // for something -- a password -- which is no refusal either.
        b'R' => match body.get(..4) {
            Some([0, 0, 0, 0]) => Err("let in without a certificate".to_owned()),
            Some(asked) => Err(format!(
                "asked how it proves who it is ({}), not refused for want of a certificate",
                u32::from_be_bytes([asked[0], asked[1], asked[2], asked[3]])
            )),
            None => Err("an authentication request of no kind".to_owned()),
        },
        other => Err(format!(
            "answered with a message of kind {:?}, not a refusal",
            char::from(other)
        )),
    }
}

/// `trusted-tls <address> <port> <name> <root>`: whether the server at the
/// address shows a certificate for `name` that chains to `root`, within its
/// lifetime -- asked as a browser asks, offering TLS 1.2 and 1.3, and judged
/// at the handshake, which a site whose clients show a certificate (Q-180)
/// refuses this client after. Said, where it does not.
pub(crate) fn trusted(arguments: &[String]) -> ExitCode {
    let [address, port, name, root] = arguments else {
        eprintln!("trusted-tls: <address> <port> <name> <root>");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("trusted-tls: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    match chained(SocketAddrV4::new(address, port), name, Path::new(root)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            println!("{why}");
            ExitCode::FAILURE
        }
    }
}

/// Whether the server at `address` shows a certificate for `name` that
/// verifies to `root` -- and if not, why.
fn chained(address: SocketAddrV4, name: &str, root: &Path) -> Result<(), String> {
    let stream = connected(address)?;
    let met = handshake(
        stream,
        name,
        &Offer {
            versions: (SslVersion::TLS1_2, SslVersion::TLS1_3),
            roots: Some(root),
            ..Offer::tls13()
        },
    )?;
    match (met.chain.first(), met.verified) {
        (None, _) => Err("no certificate is shown".to_owned()),
        (Some(_), Some(Ok(()))) => Ok(()),
        (Some(_), Some(Err(why))) => Err(format!("the certificate does not verify: {why}")),
        (Some(_), None) => Err("nothing was verified".to_owned()),
    }
}

/// What TLS 1.3's alert that a certificate is required reads as in
/// OpenSSL's words (RFC 8446, 116).
const CERTIFICATE_REQUIRED: &str = "certificate required";

/// Whether the server at `address`, asked for `name` without a certificate,
/// refuses it at the first request -- and if not, what it did.
fn without_a_certificate(address: SocketAddrV4, name: &str) -> Result<(), String> {
    let stream = connected(address)?;
    let mut met = handshake(stream, name, &Offer::tls13())
        .map_err(|why| format!("TLS 1.3 is not agreed: {why}"))?;
    match headers(&mut met.stream, name) {
        Err(why) if why.contains(CERTIFICATE_REQUIRED) => Ok(()),
        Err(why) => Err(format!("refused, but not for want of a certificate: {why}")),
        Ok(head) => Err(format!(
            "answered without a certificate: {}",
            head.lines().next().unwrap_or_default()
        )),
    }
}

/// Each finding of the server at `address` for `name`, trusting `root` where
/// one is held, a page's headers asked where `page`, and every handshake
/// naming `protocol` where there is one.
fn findings(
    address: SocketAddrV4,
    name: &str,
    root: Option<&Path>,
    (page, protocol): (bool, Option<&str>),
) -> Vec<String> {
    let offered = |offer: &Offer<'_>| -> Result<Met, String> {
        let stream = connected(address)?;
        handshake(stream, name, &Offer { protocol, ..*offer })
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
    found.extend(certificate(&met, name));
    if page {
        found.extend(match headers(&mut met.stream, name) {
            Ok(head) => strict(&head),
            Err(why) => Some(why),
        });
    }
    // Closed before the next is opened: a server that takes one connection
    // at a time would otherwise refuse each by keeping it waiting.
    drop(met);
    for (version, said) in OLDER {
        if offered(&Offer {
            versions: (version, version),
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
    found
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
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;

    use super::{findings, named, strict};

    /// A directory of the test's own, emptied first.
    fn directory(name: &str) -> PathBuf {
        let at =
            std::env::temp_dir().join(format!("atomos-testd-tls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        std::fs::create_dir_all(&at).expect("a directory");
        at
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
                .recv_timeout(Duration::from_secs(30))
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
        let at = directory("holds");
        certificate(&at, &EC, "DNS:site.test", &["-days", "2"]);
        // OpenSSL's own server takes ffdhe2048 unless told otherwise.
        let server = Server::start(&at, &["-tls1_3", "-groups", "X25519:P-256"]);
        // Its certificate its own root.
        let root = at.join("server.crt");
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), (false, None)),
            Vec::<String>::new()
        );
        // Unrooted, the same: what the prober does not hold is not asked.
        assert_eq!(
            findings(server.at(), "site.test", None, (false, None)),
            Vec::<String>::new()
        );
        // As a page, its headers are asked: s_server says no
        // Strict-Transport-Security.
        assert_eq!(
            findings(server.at(), "site.test", Some(&root), (true, None)),
            ["the page says no Strict-Transport-Security"]
        );
        // As PostgreSQL is met, its protocol named in every handshake.
        let named = Server::start(
            &at,
            &["-tls1_3", "-groups", "X25519:P-256", "-alpn", "postgresql"],
        );
        assert_eq!(
            findings(
                named.at(),
                "site.test",
                Some(&root),
                (false, Some("postgresql"))
            ),
            Vec::<String>::new()
        );
        // Asked for another name.
        let other = findings(server.at(), "other.test", Some(&root), (false, None));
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
        let at = directory("weak");
        certificate(
            &at,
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
            &at,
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
            (false, None),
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
    fn a_server_that_is_not_there_is_said_to_agree_to_no_tls_1_3() {
        let port = TcpListener::bind(("127.0.0.1", 0))
            .and_then(|listener| listener.local_addr())
            .map(|address| address.port())
            .expect("a port");
        let found = findings(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            "site.test",
            None,
            (true, None),
        );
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
        let (found, chained, refused) = std::thread::scope(|scope| {
            let found = scope.spawn(|| findings(at, "site.test", None, (true, None)));
            let chained =
                scope.spawn(|| super::chained(at, "site.test", Path::new("/nonexistent")));
            let refused = super::without_a_certificate(at, "site.test");
            (
                found.join().expect("the audit finishes"),
                chained.join().expect("the chain finishes"),
                refused,
            )
        });
        assert!(
            started.elapsed() < super::WITHIN * 3,
            "given up after {:?}",
            started.elapsed()
        );
        assert!(
            found.len() == 1 && found[0].starts_with("TLS 1.3 is not agreed: "),
            "{found:?}"
        );
        assert!(chained.is_err(), "{chained:?}");
        assert!(
            refused
                .as_ref()
                .is_err_and(|why| why.starts_with("TLS 1.3 is not agreed: ")),
            "{refused:?}"
        );
        drop(silent);
    }

    #[test]
    fn a_server_that_asks_for_a_client_s_certificate_refuses_one_that_shows_none() {
        let at = directory("refused");
        certificate(&at, &EC, "DNS:site.test", &["-days", "2"]);
        // Asking for one, and requiring it: refused at the first request.
        let asking = Server::start(&at, &["-tls1_3", "-Verify", "1", "-CAfile", "server.crt"]);
        assert_eq!(
            super::without_a_certificate(asking.at(), "site.test"),
            Ok(())
        );
        // Asking for none: answered, and said so.
        let open = Server::start(&at, &["-tls1_3"]);
        let answered = super::without_a_certificate(open.at(), "site.test");
        assert!(
            answered
                .as_ref()
                .is_err_and(|why| why.starts_with("answered without a certificate: HTTP/")),
            "{answered:?}"
        );
        // Nobody there: no handshake.
        let nobody = SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            TcpListener::bind(("127.0.0.1", 0))
                .and_then(|listener| listener.local_addr())
                .map(|address| address.port())
                .expect("a port"),
        );
        assert!(
            super::without_a_certificate(nobody, "site.test")
                .is_err_and(|why| !why.contains("certificate"))
        );
    }

    #[test]
    fn a_certificate_is_trusted_where_it_chains_to_the_root_for_the_name() {
        let at = directory("chained");
        certificate(&at, &EC, "DNS:site.test", &["-days", "2"]);
        let server = Server::start(&at, &["-tls1_3"]);
        let root = at.join("server.crt");
        assert_eq!(super::chained(server.at(), "site.test", &root), Ok(()));
        let other = super::chained(server.at(), "other.test", &root);
        assert!(
            other
                .as_ref()
                .is_err_and(|why| why.starts_with("the certificate does not verify: ")),
            "{other:?}"
        );
        // Another root: not trusted.
        let elsewhere = directory("chained-elsewhere");
        certificate(&elsewhere, &EC, "DNS:site.test", &["-days", "2"]);
        assert!(super::chained(server.at(), "site.test", &elsewhere.join("server.crt")).is_err());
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
        let at = directory("named");
        certificate(&at, &EC, "DNS:*.Office.test", &["-days", "2"]);
        let shown = openssl::x509::X509::from_pem(
            &std::fs::read(at.join("server.crt")).expect("the certificate"),
        )
        .expect("a certificate");
        assert!(named(&shown, "wiki.office.test"));
        assert!(!named(&shown, "office.test"));
        assert!(!named(&shown, "a.wiki.office.test"));
        assert!(!named(&shown, "site.test"));
    }

    #[test]
    fn a_stranger_to_postgresql_starts_as_its_protocol_says_and_is_refused_for_its_certificate() {
        use super::{refusal, startup};

        let start = startup("reporting", "notes");
        assert_eq!(
            start,
            [
                &[0, 0, 0, 39][..],
                &[0, 3, 0, 0],
                b"user\0reporting\0database\0notes\0\0",
            ]
            .concat()
        );
        // What PostgreSQL answers a client of a `cert` line that shows none.
        let refused = b"SFATAL\0VFATAL\0C28000\0Mconnection requires a valid client \
                        certificate\0Fauth.c\0\0";
        assert_eq!(refusal(b'E', refused), Ok(()));
        // Refused for something else, let in, asked for a password, or
        // answered with what is no refusal.
        let other = refusal(b'E', b"C3D000\0Mdatabase \"x\" does not exist\0\0");
        assert!(
            other
                .as_ref()
                .is_err_and(|why| why.starts_with("refused, but not for want")),
            "{other:?}"
        );
        assert_eq!(
            refusal(b'R', &[0, 0, 0, 0]),
            Err("let in without a certificate".to_owned())
        );
        assert!(refusal(b'R', &[0, 0, 0, 10]).is_err_and(|why| why.contains("(10)")));
        assert!(refusal(b'R', &[]).is_err());
        assert!(refusal(b'Z', b"I").is_err_and(|why| why.contains("'Z'")));
    }

    #[test]
    fn a_client_is_ready_once_let_in_and_said_to_be_who_it_is() {
        use super::ready;

        let framed = |kind: u8, body: &[u8]| {
            let mut out = vec![kind];
            out.extend_from_slice(&u32::try_from(body.len() + 4).expect("short").to_be_bytes());
            out.extend_from_slice(body);
            out
        };
        // Let in: authentication asked for none, a parameter, ready.
        let welcomed = [
            framed(b'R', &[0, 0, 0, 0]),
            framed(b'S', b"server_version\x0017\0"),
            framed(b'Z', b"I"),
        ]
        .concat();
        assert_eq!(ready(&mut welcomed.as_slice(), "the start"), Ok(Vec::new()));
        // Asked who it is: a row of one field, then ready.
        let answered = [
            framed(b'T', b"\0\x01session_user\0"),
            framed(b'D', &[&[0, 1, 0, 0, 0, 9][..], b"reporting"].concat()),
            framed(b'C', b"SELECT 1\0"),
            framed(b'Z', b"I"),
        ]
        .concat();
        assert_eq!(
            ready(&mut answered.as_slice(), "the question"),
            Ok(vec!["reporting".to_owned()])
        );
        // Refused for its certificate, asked for a password, cut short.
        let refused = framed(
            b'E',
            b"C28000\0Mconnection requires a valid client certificate\0\0",
        );
        assert!(
            ready(&mut refused.as_slice(), "the start")
                .is_err_and(|why| why.contains("its certificate not taken"))
        );
        let password = framed(b'R', &[0, 0, 0, 10]);
        assert!(
            ready(&mut password.as_slice(), "the start").is_err_and(|why| why.contains("(10)"))
        );
        assert!(
            ready(&mut &welcomed[..7], "the start")
                .is_err_and(|why| why.contains("after the start"))
        );
        let empty = [framed(b'D', &[0, 0]), framed(b'Z', b"I")].concat();
        assert!(
            ready(&mut empty.as_slice(), "the question").is_err_and(|why| why.contains("no field"))
        );
    }
}
