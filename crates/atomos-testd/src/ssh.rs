// SPDX-License-Identifier: Apache-2.0

//! The SSH auditor: what an SSH server of the machine's offers a client,
//! held to the cut atomos's own server offers (docs/boot/testd.md, "An SSH
//! server, audited"; roadmap M4.182). Run by the prober inside the
//! namespace it asks from, as `audit-ssh`, it says each finding on a line
//! of its own, and none where it found none.
//!
//! It reads what a server says to every client before any key is agreed --
//! its identification and its `SSH_MSG_KEXINIT`, in the clear
//! ([`atomos_testd::kexinit`]) -- over one connection, and agrees nothing:
//! every algorithm a client could be made to use is named there, each way.
//! Held where:
//!
//! - it speaks SSH 2 alone: `SSH-1.99` says it speaks SSH 1 beside it;
//! - every key exchange, host key, cipher and MAC it offers is one of the
//!   cut atomos writes into `sshd_config`, the cryptography register's
//!   (docs/modules/ssh.md, "The algorithms of the register"): ML-KEM's
//!   hybrid with X25519 alone, so that no session recorded now can be read
//!   with a quantum computer later (decision 0066); Ed25519, the one host
//!   key atomos makes (Q-128); AES-256 in GCM, nothing else;
//!   encrypt-then-MAC with SHA-512;
//! - it holds its key exchange strict, `kex-strict-s-v00@openssh.com`:
//!   OpenSSH's answer to the Terrapin attack (CVE-2023-48795), which drops
//!   messages from a handshake unseen where the sequence numbers are not
//!   reset;
//! - it compresses nothing: zlib in the server is code a client can feed.
//!
//! The cut is data of the prober's own, compiled in -- the prober depends
//! on none of the build's crates (CONTRIBUTING §5) -- and a test holds it to
//! the policy the build writes (atomos-config's `SSH_POLICY`). What holds is
//! what is written there, never what a server says: a name it does not
//! know is a finding. Not asked: the software a server names -- what the
//! image ships is its build's to answer, and a version says nothing of what
//! was patched into it -- and the host key itself, which is shown only
//! once a key is agreed: a kind outside the cut is found by its name.

use std::net::{Ipv4Addr, SocketAddrV4, TcpStream};
use std::process::ExitCode;
use std::time::Instant;

use atomos_cryptography::tls::Uninterrupted;
use atomos_error::said;
use atomos_testd::kexinit::{self, Offer};

use crate::tls::{WITHIN, connected};

/// The usage `audit-ssh` says when it is called otherwise.
const USAGE: &str = "audit-ssh: <address> <port>";

/// The usage `identify-ssh` says when it is called otherwise.
const IDENTIFY_USAGE: &str = "identify-ssh: <address> <port>";

/// What the auditor identifies itself as (RFC 4253, section 4.2).
const IDENTIFICATION: &[u8] = b"SSH-2.0-atomos_testd\r\n";

/// The key exchanges of the cut, as `KexAlgorithms` writes them.
const KEY_EXCHANGES: &str = include_str!("../data/ssh-key-exchanges");

/// The host keys of the cut, as `HostKeyAlgorithms` writes them.
const HOST_KEYS: &str = include_str!("../data/ssh-host-keys");

/// The ciphers of the cut, as `Ciphers` writes them.
const CIPHERS: &str = include_str!("../data/ssh-ciphers");

/// The MACs of the cut, as `MACs` writes them.
const MACS: &str = include_str!("../data/ssh-macs");

/// The compression of the cut, `Compression no`: none.
const COMPRESSION: &str = "none";

/// What says the server holds its key exchange strict.
const STRICT: &str = "kex-strict-s-v00@openssh.com";

/// What a server puts among its key exchanges to say what it does, and is
/// no key exchange: RFC 8308's extension negotiation, and [`STRICT`].
const SAID_AMONG_THEM: [&str; 2] = ["ext-info-s", STRICT];

/// `audit-ssh <address> <port>`: what the SSH server at the address offers
/// a client, said finding by finding -- or, where it could not be audited,
/// why, after `audit-ssh: ` -- and where its connection was not made, how
/// and why on the line the prober reads it from
/// ([`crate::answer::Failing::written`]): turned away or unanswered.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn audit(arguments: &[String]) -> ExitCode {
    let [address, port] = arguments else {
        eprintln!("{USAGE}");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("audit-ssh: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    let at = SocketAddrV4::new(address, port);
    // A server that turned the connection away, or let it go unanswered,
    // is no audit: its line says which (M3.226).
    let stream = match connected(at) {
        Ok(stream) => stream,
        Err(unconnected) => {
            println!("{}", unconnected.written());
            return ExitCode::FAILURE;
        }
    };
    match heard(at, stream) {
        Ok(offer) => {
            let found = judged(&offer);
            for finding in &found {
                println!("{finding}");
            }
            if found.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(why) => {
            eprintln!("audit-ssh: {why}");
            ExitCode::FAILURE
        }
    }
}

/// `identify-ssh <address> <port>`: the identification the SSH server at
/// the address sends every client before anything is agreed (RFC 4253,
/// section 4.2), on a line of its own, where it names the software alone;
/// where it names Debian or a package's revision as well, each of those a
/// line and a failure ([`named`]) -- as where it could not be heard, which
/// it says after `identify-ssh: `.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn identify(arguments: &[String]) -> ExitCode {
    let [address, port] = arguments else {
        eprintln!("{IDENTIFY_USAGE}");
        return ExitCode::FAILURE;
    };
    let (Ok(address), Ok(port)) = (address.parse::<Ipv4Addr>(), port.parse::<u16>()) else {
        eprintln!("identify-ssh: {address}:{port} is no address and port");
        return ExitCode::FAILURE;
    };
    match offered(SocketAddrV4::new(address, port)) {
        Ok(offer) => {
            let found = named(&offer.identification);
            if found.is_empty() {
                println!("{}", offer.identification);
                ExitCode::SUCCESS
            } else {
                for finding in &found {
                    println!("{finding}");
                }
                ExitCode::FAILURE
            }
        }
        Err(why) => {
            eprintln!("identify-ssh: {why}");
            ExitCode::FAILURE
        }
    }
}

/// What a server's `identification` names beyond the protocol, the
/// software and its version (`SSH-2.0-OpenSSH_10.0p2`), each a finding:
/// Debian's name, in any case, and a package's revision -- Debian's
/// `+deb<release>u<update>`, or a word of the comments after the software
/// with a part after a `-` that begins with a digit, as `Debian-7` and
/// `Ubuntu-3ubuntu13` say it. None where it names the software alone.
fn named(identification: &str) -> Vec<String> {
    let mut found = Vec::new();
    if identification.to_ascii_lowercase().contains("debian") {
        found.push(format!("{identification}: it names Debian"));
    }
    let comments = identification
        .split_once(' ')
        .map_or("", |(_, comments)| comments);
    let revised = identification.contains("+deb")
        || comments.split(' ').any(|word| {
            word.split('-')
                .skip(1)
                .any(|part| part.starts_with(|first: char| first.is_ascii_digit()))
        });
    if revised {
        found.push(format!("{identification}: it names a package's revision"));
    }
    found
}

/// What the server at `address` offers a client: connected to within
/// [`WITHIN`] and heard ([`heard`]) -- or why not, its connection's
/// outcome said as text.
fn offered(address: SocketAddrV4) -> Result<Offer, String> {
    heard(address, connected(address)?)
}

/// What the server at `address` offers a client over `stream`, a
/// connection made to it within [`WITHIN`]: told this auditor's
/// identification, and heard up to its `SSH_MSG_KEXINIT` within as long
/// again from then, however slowly the server says it.
fn heard(address: SocketAddrV4, mut stream: Uninterrupted<TcpStream>) -> Result<Offer, String> {
    stream.set_deadline(Some(Instant::now() + WITHIN));
    kexinit::asked(stream, IDENTIFICATION)
        .map_err(|unheard| format!("{address}: {}", said(&unheard)))
}

/// Each finding of `offer`, in the order its lists name them: none where it
/// holds.
fn judged(offer: &Offer) -> Vec<String> {
    let mut found = Vec::new();
    if offer.protocol() != "2.0" {
        found.push(format!(
            "(gen) {}: it speaks SSH 1 beside SSH 2",
            offer.identification
        ));
    }
    let exchanges: Vec<&String> = offer
        .key_exchange
        .iter()
        .filter(|name| !SAID_AMONG_THEM.contains(&name.as_str()))
        .collect();
    found.extend(outside("kex", exchanges, KEY_EXCHANGES));
    if !offer.key_exchange.iter().any(|name| name == STRICT) {
        found.push(format!(
            "(kex) {STRICT} is not offered: the key exchange is not held strict against the \
             Terrapin attack (CVE-2023-48795)"
        ));
    }
    found.extend(outside("key", &offer.host_keys, HOST_KEYS));
    found.extend(outside("enc", both(&offer.ciphers), CIPHERS));
    found.extend(outside("mac", both(&offer.macs), MACS));
    found.extend(outside("comp", both(&offer.compression), COMPRESSION));
    found
}

/// The names of a list with a direction, each way, each once: the client's
/// to the server's first.
fn both(lists: &[Vec<String>; 2]) -> Vec<&String> {
    let mut names: Vec<&String> = Vec::new();
    for name in lists.iter().flatten() {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// A finding of the kind `kind` for each of `offered` that the cut's list
/// `cut` does not name -- and one where it offers none at all, which no
/// client can agree on.
fn outside<'a>(
    kind: &str,
    offered: impl IntoIterator<Item = &'a String>,
    cut: &str,
) -> Vec<String> {
    let cut: Vec<&str> = cut.trim_ascii().split(',').collect();
    let offered: Vec<&String> = offered.into_iter().collect();
    if offered.is_empty() {
        return vec![format!("({kind}) none is offered")];
    }
    offered
        .into_iter()
        .filter(|name| !cut.contains(&name.as_str()))
        .map(|name| format!("({kind}) {name}: outside the cut, {}", cut.join(",")))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};

    use atomos_cryptography::ssh::wire::{Bounded, Writer};
    use atomos_testd::kexinit::Offer;

    use super::{judged, offered};

    fn names(list: &str) -> Vec<String> {
        list.split(',')
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect()
    }

    /// What OpenSSH 10.0 offers under the policy atomos writes into its
    /// `sshd_config` (atomos-config's `SSH_POLICY`): each list as a
    /// directive names it, the key exchanges followed by what OpenSSH says
    /// among them -- that it takes extensions, and holds the exchange
    /// strict -- and compression `none` for `Compression no`.
    fn atomos_s() -> Offer {
        let directive = |keyword: &str| {
            atomos_config::expectations::SSH_POLICY
                .iter()
                .find(|directive| directive.keyword == keyword)
                .map_or_else(
                    || panic!("the policy says no {keyword}"),
                    |directive| directive.value,
                )
        };
        assert_eq!(directive("Compression"), "no");
        let both = |list: &str| [names(list), names(list)];
        Offer {
            identification: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4".to_owned(),
            key_exchange: names(&format!(
                "{},ext-info-s,kex-strict-s-v00@openssh.com",
                directive("KexAlgorithms")
            )),
            host_keys: names(directive("HostKeyAlgorithms")),
            ciphers: both(directive("Ciphers")),
            macs: both(directive("MACs")),
            compression: both("none"),
        }
    }

    /// Verifies: REQ-TEST-848. Technique: partition. Oracle: specification.
    #[test]
    fn the_server_atomos_configures_holds() {
        assert_eq!(judged(&atomos_s()), Vec::<String>::new());
    }

    /// Verifies: REQ-TEST-848. Technique: exhaustive. Oracle: specification.
    #[test]
    fn the_cut_is_the_one_the_build_writes_into_sshd_config() {
        // The prober's own data, held to the build's policy: a cut widened
        // or narrowed in one and not the other fails here, never on a
        // machine.
        let policy = |keyword: &str| {
            atomos_config::expectations::SSH_POLICY
                .iter()
                .find(|directive| directive.keyword == keyword)
                .map(|directive| directive.value)
        };
        for (keyword, cut) in [
            ("KexAlgorithms", super::KEY_EXCHANGES),
            ("HostKeyAlgorithms", super::HOST_KEYS),
            ("Ciphers", super::CIPHERS),
            ("MACs", super::MACS),
        ] {
            assert_eq!(Some(cut.trim_ascii()), policy(keyword), "{keyword}");
        }
        assert_eq!(policy("Compression"), Some("no"));
        assert_eq!(super::COMPRESSION, "none");
    }

    /// The lists of the cut, as a finding names them.
    const KEX_CUT: &str = "mlkem768x25519-sha256";
    const KEY_CUT: &str = "ssh-ed25519-cert-v01@openssh.com,ssh-ed25519";
    const ENC_CUT: &str = "aes256-gcm@openssh.com";
    const MAC_CUT: &str = "hmac-sha2-512-etm@openssh.com";

    /// Verifies: REQ-TEST-848. Technique: partition. Oracle: specification.
    #[test]
    fn what_lies_outside_the_cut_is_found_however_safe_it_is_elsewhere() {
        // AES in CTR mode, AES-128 in GCM and ChaCha20-Poly1305, which the
        // cut leaves out (docs/modules/ssh.md), a 128-bit UMAC and SHA-256's
        // encrypt-then-MAC, and NTRU Prime's hybrid beside ML-KEM's.
        let both = |list: &str| [names(list), names(list)];
        let offer = Offer {
            key_exchange: names(
                "mlkem768x25519-sha256,sntrup761x25519-sha512,ext-info-s,\
                 kex-strict-s-v00@openssh.com",
            ),
            ciphers: both(
                "chacha20-poly1305@openssh.com,aes256-ctr,aes256-gcm@openssh.com,\
                 aes128-gcm@openssh.com",
            ),
            macs: both(
                "umac-128-etm@openssh.com,hmac-sha2-512-etm@openssh.com,\
                 hmac-sha2-256-etm@openssh.com",
            ),
            ..atomos_s()
        };
        assert_eq!(
            judged(&offer),
            [
                format!("(kex) sntrup761x25519-sha512: outside the cut, {KEX_CUT}"),
                format!("(enc) chacha20-poly1305@openssh.com: outside the cut, {ENC_CUT}"),
                format!("(enc) aes256-ctr: outside the cut, {ENC_CUT}"),
                format!("(enc) aes128-gcm@openssh.com: outside the cut, {ENC_CUT}"),
                format!("(mac) umac-128-etm@openssh.com: outside the cut, {MAC_CUT}"),
                format!("(mac) hmac-sha2-256-etm@openssh.com: outside the cut, {MAC_CUT}"),
            ]
        );
    }

    /// Verifies: REQ-TEST-848. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_debian_server_as_it_ships_is_found_weak_name_by_name() {
        // OpenSSH 10.0 with Debian's defaults: classical key exchanges, an
        // ECDSA and an RSA host key, MACs over the plaintext and SHA-1, and
        // compression after login.
        let both = |list: &str| [names(list), names(list)];
        let offer = Offer {
            key_exchange: names(
                "mlkem768x25519-sha256,curve25519-sha256,ecdh-sha2-nistp256,\
                 ext-info-s,kex-strict-s-v00@openssh.com",
            ),
            host_keys: names("rsa-sha2-512,ssh-ed25519"),
            ciphers: both("aes128-cbc,aes256-gcm@openssh.com"),
            macs: both("hmac-sha2-256-etm@openssh.com,hmac-sha1"),
            compression: both("none,zlib@openssh.com"),
            ..atomos_s()
        };
        assert_eq!(
            judged(&offer),
            [
                format!("(kex) curve25519-sha256: outside the cut, {KEX_CUT}"),
                format!("(kex) ecdh-sha2-nistp256: outside the cut, {KEX_CUT}"),
                format!("(key) rsa-sha2-512: outside the cut, {KEY_CUT}"),
                format!("(enc) aes128-cbc: outside the cut, {ENC_CUT}"),
                format!("(mac) hmac-sha2-256-etm@openssh.com: outside the cut, {MAC_CUT}"),
                format!("(mac) hmac-sha1: outside the cut, {MAC_CUT}"),
                "(comp) zlib@openssh.com: outside the cut, none".to_owned(),
            ]
        );
    }

    /// Verifies: REQ-TEST-848. Technique: decision-table. Oracle: specification.
    #[test]
    fn each_direction_is_judged_and_a_name_found_once() {
        let offer = Offer {
            ciphers: [
                names("aes256-gcm@openssh.com,3des-cbc"),
                names("3des-cbc,arcfour,aes256-gcm@openssh.com"),
            ],
            ..atomos_s()
        };
        assert_eq!(
            judged(&offer),
            [
                format!("(enc) 3des-cbc: outside the cut, {ENC_CUT}"),
                format!("(enc) arcfour: outside the cut, {ENC_CUT}"),
            ]
        );
    }

    /// Verifies: REQ-TEST-848. Technique: decision-table. Oracle: specification.
    #[test]
    fn ssh_1_beside_2_a_handshake_not_held_strict_and_an_empty_list_are_found() {
        let offer = Offer {
            identification: "SSH-1.99-Old".to_owned(),
            key_exchange: names("mlkem768x25519-sha256,ext-info-s"),
            host_keys: Vec::new(),
            compression: [Vec::new(), names("none")],
            ..atomos_s()
        };
        assert_eq!(
            judged(&offer),
            [
                "(gen) SSH-1.99-Old: it speaks SSH 1 beside SSH 2",
                "(kex) kex-strict-s-v00@openssh.com is not offered: the key exchange is not \
                 held strict against the Terrapin attack (CVE-2023-48795)",
                "(key) none is offered",
            ]
        );
        let only_said = Offer {
            key_exchange: names("ext-info-s,kex-strict-s-v00@openssh.com"),
            ..atomos_s()
        };
        assert_eq!(judged(&only_said), ["(kex) none is offered"]);
    }

    /// A server on the loopback that says `said` to the one client it
    /// accepts, once it has read the client's identification, and how to
    /// reach it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn serving(said: Vec<u8>) -> (SocketAddrV4, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().expect("a client");
            let mut identified = [0_u8; super::IDENTIFICATION.len()];
            client
                .read_exact(&mut identified)
                .expect("the client's identification");
            client.write_all(&said).expect("said");
            identified.to_vec()
        });
        (SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), server)
    }

    /// An opening as `sshd` says it: its identification, then its
    /// `SSH_MSG_KEXINIT` of `offer`'s lists in a packet, padded to eight.
    fn opening(offer: &Offer) -> Vec<u8> {
        let mut payload = vec![20];
        payload.extend_from_slice(&[0; 16]);
        let [ciphers_in, ciphers_out] = &offer.ciphers;
        let [macs_in, macs_out] = &offer.macs;
        let [compressed_in, compressed_out] = &offer.compression;
        for list in [
            &offer.key_exchange,
            &offer.host_keys,
            ciphers_in,
            ciphers_out,
            macs_in,
            macs_out,
            compressed_in,
            compressed_out,
            &Vec::new(),
            &Vec::new(),
        ] {
            let joined = list.join(",");
            Writer::new(&mut payload)
                .string(Bounded::new("name-list", joined.as_bytes()).expect("a short list"));
        }
        Writer::new(&mut payload).byte(0).uint32(0);
        let padding = 4 + (8 - (payload.len() + 9) % 8) % 8;
        let mut bytes = format!("{}\r\n", offer.identification).into_bytes();
        Writer::new(&mut bytes)
            .uint32(u32::try_from(payload.len() + padding + 1).expect("a short packet"))
            .byte(u8::try_from(padding).expect("a byte"));
        bytes.extend(payload);
        bytes.extend(std::iter::repeat_n(0, padding));
        bytes
    }

    /// Verifies: REQ-TEST-847. Technique: scenario. Oracle: observation.
    #[test]
    fn a_server_is_heard_over_the_wire_after_the_auditor_identifies_itself() {
        let (at, server) = serving(opening(&atomos_s()));
        assert_eq!(offered(at), Ok(atomos_s()));
        assert_eq!(
            server.join().expect("the server ends"),
            b"SSH-2.0-atomos_testd\r\n"
        );
    }

    /// Verifies: REQ-TEST-847. Technique: fault-injection. Oracle: observation.
    #[test]
    fn a_server_that_ends_the_connection_or_is_not_there_is_not_audited() {
        let (at, server) = serving(b"SSH-2.0-OpenSSH_10.0\r\n".to_vec());
        assert_eq!(
            offered(at),
            Err(format!(
                "{at}: the connection ended before its first packet"
            ))
        );
        server.join().expect("the server ends");
        // A port held by nobody who listens: refused.
        let (_held, at) = atomos_testkit::listening::refusing();
        let why = offered(at).expect_err("nobody answers");
        assert!(why.starts_with(&format!("{at}: ")), "{why}");
    }

    /// Verifies: REQ-IMAGE-363. Technique: equivalence partitioning of
    /// identifications -- the software alone, Debian's default with and
    /// without an update, another distribution's revision, Debian's name
    /// alone, a revision alone. Oracle: RFC 4253 section 4.2, and the
    /// lines Debian's and Ubuntu's sshd send.
    #[test]
    fn an_identification_that_names_the_software_alone_holds_and_debian_or_a_revision_is_found() {
        assert_eq!(super::named("SSH-2.0-OpenSSH_10.0p2"), Vec::<String>::new());
        assert_eq!(super::named("SSH-2.0-OpenSSH_9.9"), Vec::<String>::new());
        let both = |identification: &str| {
            vec![
                format!("{identification}: it names Debian"),
                format!("{identification}: it names a package's revision"),
            ]
        };
        for debian in [
            "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4",
            "SSH-2.0-OpenSSH_10.0p2 Debian-7",
            "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
        ] {
            assert_eq!(super::named(debian), both(debian), "{debian}");
        }
        assert_eq!(
            super::named("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
            ["SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13: it names a package's revision"]
        );
        assert_eq!(
            super::named("SSH-2.0-OpenSSH_10.0p2 debian"),
            ["SSH-2.0-OpenSSH_10.0p2 debian: it names Debian"]
        );
        assert_eq!(
            super::named("SSH-2.0-OpenSSH_10.0p2+deb13u4"),
            ["SSH-2.0-OpenSSH_10.0p2+deb13u4: it names a package's revision"]
        );
        // A comment that is no revision: a word with no digit after a `-`.
        assert_eq!(
            super::named("SSH-2.0-OpenSSH_10.0p2 hardened-build"),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-IMAGE-363. Technique: partition. Oracle: specification.
    #[test]
    fn identify_ssh_is_called_with_an_address_and_a_port_and_holds_a_bare_identification() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let called = |words: &[&str]| {
            let arguments: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            exit(super::identify(&arguments))
        };
        let failed = exit(std::process::ExitCode::FAILURE);
        assert_eq!(called(&["10.0.0.1"]), failed);
        assert_eq!(called(&["gateway", "22"]), failed);
        let bare = Offer {
            identification: "SSH-2.0-OpenSSH_10.0p2".to_owned(),
            ..atomos_s()
        };
        let (at, server) = serving(opening(&bare));
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            exit(std::process::ExitCode::SUCCESS)
        );
        server.join().expect("the server ends");
        // Debian's default: found.
        let (at, server) = serving(opening(&atomos_s()));
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            failed
        );
        server.join().expect("the server ends");
        // Nothing heard: no identification to hold.
        let (at, server) = serving(Vec::new());
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            failed
        );
        server.join().expect("the server ends");
    }

    /// Verifies: REQ-TEST-847. Technique: partition. Oracle: specification.
    #[test]
    fn audit_ssh_is_called_with_an_address_and_a_port() {
        let exit = |code: std::process::ExitCode| format!("{code:?}");
        let called = |words: &[&str]| {
            let arguments: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
            exit(super::audit(&arguments))
        };
        let failed = exit(std::process::ExitCode::FAILURE);
        assert_eq!(called(&["10.0.0.1"]), failed);
        assert_eq!(called(&["10.0.0.1", "ssh"]), failed);
        assert_eq!(called(&["gateway", "22"]), failed);
        let (at, server) = serving(opening(&atomos_s()));
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            exit(std::process::ExitCode::SUCCESS)
        );
        server.join().expect("the server ends");
        let weak = Offer {
            compression: [names("zlib"), names("zlib")],
            ..atomos_s()
        };
        let (at, server) = serving(opening(&weak));
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            failed
        );
        server.join().expect("the server ends");
        let (at, server) = serving(Vec::new());
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            failed
        );
        server.join().expect("the server ends");
        // A port that turns the connection away: no audit -- the line the
        // prober reads as a refusal is said (M3.226).
        let (_held, at) = atomos_testkit::listening::refusing();
        assert_eq!(
            called(&[&at.ip().to_string(), &at.port().to_string()]),
            exit(std::process::ExitCode::FAILURE)
        );
        let refused = super::connected(at).expect_err("turned away");
        assert_eq!(
            refused.outcome,
            crate::answer::Outcome::Refused,
            "{refused:?}"
        );
    }

    /// A server on the loopback that says `said` to each client it accepts,
    /// once it has read the client's identification line, and closes; until
    /// a client says `stop` as its line.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn serving_each(said: Vec<u8>) -> (SocketAddrV4, std::thread::JoinHandle<usize>) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = std::thread::spawn(move || {
            let mut served = 0;
            for client in listener.incoming() {
                let mut client = std::io::BufReader::new(client.expect("a client"));
                let mut line = Vec::new();
                if std::io::BufRead::read_until(&mut client, b'\n', &mut line).is_err() {
                    continue;
                }
                if line == b"stop\n" {
                    return served;
                }
                served += 1;
                let _ = client.get_mut().write_all(&said);
            }
            served
        });
        (SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), server)
    }

    /// What `ssh-audit` fails or warns about in what the server at `at`
    /// offers, each as the auditor writes the kind and the name of its
    /// finding, `(kex) curve25519-sha256` -- and the Terrapin attack as the
    /// strict marker it misses -- each line it marked that names neither,
    /// and all it said.
    fn ssh_audit_s(at: SocketAddrV4) -> (Vec<String>, Vec<String>, String) {
        let ran = atomos_testkit::run::command("ssh-audit")
            .args([
                "--no-colors",
                "--batch",
                "--timeout=10",
                &format!("--port={}", at.port()),
                &at.ip().to_string(),
            ])
            .output()
            .expect("ssh-audit runs");
        let said = String::from_utf8_lossy(&ran.stdout).into_owned();
        let (mut marked, mut unmapped) = (Vec::new(), Vec::new());
        for line in said.lines().map(str::trim) {
            if !(line.contains("[fail]") || line.contains("[warn]")) {
                continue;
            }
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                _ if line.contains("Terrapin") => {
                    marked.push(format!("(kex) {}", super::STRICT));
                }
                (Some(kind @ ("(kex)" | "(key)" | "(enc)" | "(mac)")), Some(name)) => {
                    marked.push(format!("{kind} {name}"));
                }
                _ => unmapped.push(line.to_owned()),
            }
        }
        (marked, unmapped, said)
    }

    /// Verifies: REQ-TEST-848. Technique: differential. Oracle: reference.
    #[test]
    #[ignore = "an oracle: needs ssh-audit, and the mechanism stage runs it"]
    fn ssh_audit_fails_or_warns_about_nothing_the_auditor_lets_pass() {
        // Three servers' openings, as OpenSSH 10.0 says them: atomos's
        // cut, Debian's defaults, and what nobody should offer -- each an
        // identification and an SSH_MSG_KEXINIT, the server ending the
        // connection there, so that ssh-audit judges what is offered by its
        // name, as the auditor does, and shows no host key. Whatever
        // ssh-audit marks of an algorithm, the auditor finds; what it marks
        // otherwise is said, so that a kind of finding it gains is seen
        // here first.
        let both = |list: &str| [names(list), names(list)];
        let debian_s = Offer {
            key_exchange: names(
                "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,\
                 curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,\
                 ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,\
                 diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,\
                 diffie-hellman-group14-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
            ),
            host_keys: names("rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519"),
            ciphers: both(
                "chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,\
                 aes128-gcm@openssh.com,aes256-gcm@openssh.com",
            ),
            macs: both(
                "umac-64-etm@openssh.com,umac-128-etm@openssh.com,\
                 hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,\
                 hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,\
                 hmac-sha2-256,hmac-sha2-512,hmac-sha1",
            ),
            compression: both("none,zlib@openssh.com"),
            ..atomos_s()
        };
        let nobody_s = Offer {
            key_exchange: names(
                "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,ext-info-s",
            ),
            host_keys: names("ssh-rsa,ssh-dss"),
            ciphers: both("3des-cbc,aes128-cbc,arcfour,blowfish-cbc"),
            macs: both("hmac-md5,hmac-sha1-96,hmac-md5-etm@openssh.com"),
            compression: both("none,zlib"),
            ..atomos_s()
        };
        for (whose, offer) in [
            ("atomos's", atomos_s()),
            ("Debian's", debian_s),
            ("nobody's", nobody_s),
        ] {
            // Both read the same server: the auditor as the prober runs it,
            // and ssh-audit.
            let (at, server) = serving_each(opening(&offer));
            let read = offered(at).expect("the auditor reads the offer");
            assert_eq!(read, offer, "the auditor read another offer");
            let found: Vec<String> = judged(&read)
                .iter()
                .map(|finding| finding.split(':').next().unwrap_or_default().to_owned())
                .collect();
            let (marked, unmapped, said) = ssh_audit_s(at);
            eprintln!("ssh-audit of {whose} server:\n{said}");
            let mut stop = std::net::TcpStream::connect(at).expect("the server");
            stop.write_all(b"stop\n").expect("told");
            let connections = server.join().expect("the server ends");
            assert!(connections > 1, "ssh-audit never connected");
            let missed: Vec<&String> = marked
                .iter()
                .filter(|marked| {
                    !found.iter().any(|found| {
                        found == *marked || found.starts_with(&format!("{marked} is not"))
                    })
                })
                .collect();
            assert!(
                missed.is_empty() && unmapped.is_empty(),
                "ssh-audit marks what the auditor lets pass: {missed:#?}; \
                 and lines of no algorithm: {unmapped:#?}; the auditor found {found:#?}"
            );
            // It audited what was offered: it names the first key exchange,
            // and finds what is weak where something is.
            assert!(
                said.contains(&format!("(kex) {}", offer.key_exchange[0])),
                "ssh-audit did not read the offer:\n{said}"
            );
            assert_eq!(
                marked.is_empty(),
                offer == atomos_s(),
                "ssh-audit of {whose} server:\n{said}"
            );
        }
    }
}
