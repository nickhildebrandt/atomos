// SPDX-License-Identifier: Apache-2.0

//! A client kept apart reaching a machine, asked as the prober asks it
//! (docs/planning/the-prober.md: `reached-apart`, Q-492): the daemon's
//! `reach-apart`, in network namespaces the test makes, against servers of
//! the test's own -- one that answers and closes without reading what it
//! was sent, the program of realuse-r20's round, one that reads first, one
//! that closes at once -- on a direct path, and behind a stand-in provider
//! that answers for the machine's address, whose tracking drops what
//! follows the handshake or rejects it with a reset. Each case is asked
//! [`ASKED`] times and gives the same verdict every time.
//!
//! The network: the test runs itself again as root of a user, mount and
//! network namespace of its own, which is the machine's -- its card `wire`
//! at 192.168.10.5, the servers threads of the test -- and makes three
//! more: `probe0`, the prober's, its card `wire` at 192.168.10.100;
//! `provider`, the network's provider, its card `lan` at 192.168.10.1,
//! forwarding; and `switch`, a bridge the three cards' other ends are
//! ports of.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, TcpListener};

use atomos_testkit::timeout::Timeout;

/// The daemon.
const DAEMON: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// Set, to the case's name, where the test runs itself again as root of a
/// user, mount and network namespace of its own.
const INSIDE: &str = "ATOMOS_TESTD_REACHING_CASE";

/// How many times each case is asked.
const ASKED: usize = 50;

/// The machine's address on the network.
const MACHINE: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 5);

/// The prober's own address there.
const PROBER: &str = "192.168.10.100";

/// The port of the server that answers and closes without reading.
const ANSWERS_UNREAD: u16 = 9123;

/// The port of the server that reads the line before it answers and
/// closes.
const READS_FIRST: u16 = 9124;

/// The port of the server that closes at once, neither reading nor
/// answering.
const CLOSES: u16 = 9125;

/// What the servers answer: the free bytes of a file system, as
/// realuse-r20's developer's program answers them.
const ANSWER: &[u8] = b"16923099136\n";

/// What stands on the network beside the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Beside {
    /// The provider answers for no address but its own: the client's
    /// packets go to the machine directly.
    Nothing,
    /// The provider answers for every address of its network
    /// (`proxy_arp_pvlan`), and its forwarding drops what its tracking
    /// finds invalid -- what follows a handshake it saw one way of.
    Dropping,
    /// As [`Beside::Dropping`], but it rejects that with a reset.
    Rejecting,
    /// Nothing, but the machine's bare acknowledgements to the prober are
    /// lost on their way: what proves the line reached it is its reset
    /// alone.
    AcknowledgementLost,
}

/// One case: what stands beside, the port asked, and the verdict every
/// asking is to give.
struct Case {
    beside: Beside,
    port: u16,
    verdict: Verdict,
}

/// The verdict a case is to give.
#[derive(Debug, Clone, Copy)]
enum Verdict {
    /// The machine alone answers for its address: the verdict as said.
    Alone(&'static str),
    /// The provider answers for it beside the machine: failed, the
    /// machine's own path held and the provider's as said, each by way of
    /// its hardware address, in the order of their text.
    BesideTheProvider(&'static str),
}

/// The verdict where the machine's kernel acknowledged the line, the
/// machine alone answering for its address.
const ACKNOWLEDGED: &str = "held\tthe machine acknowledged the 16 bytes sent\n";

/// What the path by way of the machine's own hardware address comes to
/// where the provider answers beside it.
const THE_MACHINE_S_PATH: &str = "held the machine acknowledged the 16 bytes sent";

/// The verdict where the machine's reset acknowledged it.
const RESET_ACKNOWLEDGED: &str = "held\tthe machine's reset acknowledged the 16 bytes sent: the \
                                  program behind the port ended the connection before it read \
                                  them\n";

/// What the provider's path comes to where nothing acknowledged the line.
const NOTHING: &str = "failed nothing acknowledged the 16 bytes sent within 3 s -- what a \
                       client meets whose packets reach the machine one way and its answers \
                       another";

/// What it comes to where a reset came instead.
const RESET: &str = "failed the connection was reset, and nothing acknowledged the 16 bytes \
                     sent: a reset alone is no proof they arrived";

/// The case named `name`.
fn case(name: &str) -> Case {
    let (beside, port, verdict) = match name {
        "direct-unread" => (
            Beside::Nothing,
            ANSWERS_UNREAD,
            Verdict::Alone(ACKNOWLEDGED),
        ),
        "direct-read" => (Beside::Nothing, READS_FIRST, Verdict::Alone(ACKNOWLEDGED)),
        "dropping-unread" => (
            Beside::Dropping,
            ANSWERS_UNREAD,
            Verdict::BesideTheProvider(NOTHING),
        ),
        "dropping-read" => (
            Beside::Dropping,
            READS_FIRST,
            Verdict::BesideTheProvider(NOTHING),
        ),
        "rejecting-unread" => (
            Beside::Rejecting,
            ANSWERS_UNREAD,
            Verdict::BesideTheProvider(RESET),
        ),
        "rejecting-read" => (
            Beside::Rejecting,
            READS_FIRST,
            Verdict::BesideTheProvider(RESET),
        ),
        "acknowledgement-lost" => (
            Beside::AcknowledgementLost,
            CLOSES,
            Verdict::Alone(RESET_ACKNOWLEDGED),
        ),
        _ => panic!("no case {name}"),
    };
    Case {
        beside,
        port,
        verdict,
    }
}

/// The case named `name` asked as the test `test`: run again in
/// namespaces of its own where it is not inside them, asked there where
/// it is.
fn case_asked(test: &str, name: &str) {
    if std::env::var(INSIDE).as_deref() == Ok(name) {
        asked_inside(&case(name));
        return;
    }
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Scenario.duration().as_secs().to_string())
        .args(["unshare", "--user", "--map-root-user", "--mount", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            test,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, name)
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(ran.status.success(), "{name}: {said}");
    assert!(said.contains("1 passed"), "{name}: {said}");
}

/// Where the programs the test runs are: the administrator's tools --
/// `sysctl`, `nft` -- among them.
const PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// `argv` run to its end within the bound of an answer, which is to work.
fn ran(argv: &[&str]) -> String {
    let (program, arguments) = argv.split_first().expect("a program");
    let ran = atomos_testkit::run::command("timeout")
        .arg(Timeout::Answer.duration().as_secs().to_string())
        .arg(program)
        .args(arguments)
        .env("PATH", PATH)
        .output()
        .unwrap_or_else(|error| panic!("{argv:?}: {}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "{argv:?}: {}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// Each step of `steps` run, as [`ran`] runs it.
fn each(steps: &[&[&str]]) {
    for step in steps {
        ran(step);
    }
}

/// The network laid, the servers listening, what stands beside as the case
/// says, and the case asked [`ASKED`] times: every verdict its own.
fn asked_inside(case: &Case) {
    network_laid();
    machine_serving(ANSWERS_UNREAD, answered_unread);
    machine_serving(READS_FIRST, read_first);
    machine_serving(CLOSES, drop);
    stood_beside(case.beside);
    let address = MACHINE.to_string();
    let port = case.port.to_string();
    let verdicts: Vec<String> = (0..ASKED)
        .map(|_| {
            ran(&[
                "ip",
                "netns",
                "exec",
                "probe0",
                DAEMON,
                "reach-apart",
                &address,
                &port,
            ])
        })
        .collect();
    let expected = match case.verdict {
        Verdict::Alone(said) => said.to_owned(),
        Verdict::BesideTheProvider(the_provider_s_path) => {
            let mut paths = [
                (hardware(&[], "wire"), THE_MACHINE_S_PATH),
                (hardware(&["-n", "provider"], "lan"), the_provider_s_path),
            ];
            paths.sort_unstable();
            let [(first, its), (second, its_own)] = paths;
            format!(
                "failed\tnot each of the 2 hardware addresses that answer for {MACHINE} held: by \
                 way of {first}, {its}; by way of {second}, {its_own}\n"
            )
        }
    };
    for (asking, verdict) in verdicts.iter().enumerate() {
        assert_eq!(
            verdict, &expected,
            "asking {asking} of {ASKED}; all: {verdicts:#?}"
        );
    }
}

/// The hardware address of the card `card`, in the namespace `ip`'s
/// `options` name, as arping says it too: each byte two hexadecimal digits.
fn hardware(options: &[&str], card: &str) -> String {
    let shown = ran(&[&["ip"], options, &["-o", "link", "show", "dev", card]].concat());
    let (_, after) = shown
        .split_once("link/ether ")
        .unwrap_or_else(|| panic!("{card} has a hardware address: {shown}"));
    after
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// A server of the machine's on `port`, each connection it takes handled
/// by `serve` on a thread of its own, for as long as the test runs: bound
/// before this returns, so that a connection asked after is taken.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn machine_serving(port: u16, serve: fn(std::net::TcpStream)) {
    let listener = TcpListener::bind((MACHINE, port)).expect("the server's port");
    std::thread::spawn(move || {
        for connection in listener.incoming().flatten() {
            serve(connection);
        }
    });
}

/// A connection answered and closed, what it was sent never read:
/// realuse-r20's developer's program.
fn answered_unread(mut connection: std::net::TcpStream) {
    let _ = connection.write_all(ANSWER);
}

/// A connection read as far as the line's end, then answered and closed.
fn read_first(mut connection: std::net::TcpStream) {
    let mut line = [0_u8; 16];
    if connection.read_exact(&mut line).is_ok() {
        let _ = connection.write_all(ANSWER);
    }
}

/// The namespaces and their cards, each card proven to carry frames before
/// a case is asked: the machine's by the kernel's word that it transmits,
/// the prober's and the provider's by the machine answering each of them
/// for its address.
fn network_laid() {
    each(&[
        &["mount", "-t", "tmpfs", "tmpfs", "/run"],
        &["mkdir", "/run/netns"],
        &["ip", "link", "set", "lo", "up"],
        &["ip", "netns", "add", "probe0"],
        &["ip", "netns", "add", "provider"],
        &["ip", "netns", "add", "switch"],
        &[
            "ip", "-n", "switch", "link", "add", "bridge", "type", "bridge",
        ],
        &["ip", "-n", "switch", "link", "set", "bridge", "up"],
        &[
            "ip", "link", "add", "wire", "type", "veth", "peer", "name", "machine", "netns",
            "switch",
        ],
        &[
            "ip", "-n", "probe0", "link", "add", "wire", "type", "veth", "peer", "name", "prober",
            "netns", "switch",
        ],
        &[
            "ip", "-n", "provider", "link", "add", "lan", "type", "veth", "peer", "name",
            "provider", "netns", "switch",
        ],
    ]);
    for port in ["machine", "prober", "provider"] {
        each(&[
            &[
                "ip", "-n", "switch", "link", "set", port, "master", "bridge",
            ],
            &["ip", "-n", "switch", "link", "set", port, "up"],
        ]);
    }
    each(&[
        &["ip", "address", "add", "192.168.10.5/24", "dev", "wire"],
        &["ip", "link", "set", "wire", "up"],
        &["ip", "-n", "probe0", "link", "set", "lo", "up"],
        &[
            "ip",
            "-n",
            "probe0",
            "address",
            "add",
            "192.168.10.100/24",
            "dev",
            "wire",
        ],
        &["ip", "-n", "probe0", "link", "set", "wire", "up"],
        &["ip", "-n", "provider", "link", "set", "lo", "up"],
        &[
            "ip",
            "-n",
            "provider",
            "address",
            "add",
            "192.168.10.1/24",
            "dev",
            "lan",
        ],
        &["ip", "-n", "provider", "link", "set", "lan", "up"],
    ]);
    atomos_testkit::card::transmitting("wire")
        .unwrap_or_else(|error| panic!("the machine's card: {}", atomos_error::said(&error)));
    for (namespace, card) in [("probe0", "wire"), ("provider", "lan")] {
        ran(&[
            "ip",
            "netns",
            "exec",
            namespace,
            "busybox",
            "arping",
            "-f",
            "-c",
            "5",
            "-w",
            "10",
            "-I",
            card,
            "192.168.10.5",
        ]);
    }
}

/// What stands beside the machine laid, as `beside` says: the provider
/// forwarding, sending no redirect, and -- where it answers for the
/// machine -- answering for every address of its network, its tracking
/// dropping or rejecting what it finds invalid; or the machine's bare
/// acknowledgements to the prober dropped as they leave it.
fn stood_beside(beside: Beside) {
    let provider = |argv: &[&str]| ran(&[&["ip", "netns", "exec", "provider"], argv].concat());
    provider(&[
        "sysctl",
        "-q",
        "-w",
        "net.ipv4.ip_forward=1",
        "net.ipv4.conf.all.send_redirects=0",
        "net.ipv4.conf.lan.send_redirects=0",
    ]);
    let invalid = match beside {
        Beside::Nothing => return,
        Beside::AcknowledgementLost => {
            ran(&[
                "nft",
                &format!(
                    "add table inet lost; add chain inet lost output {{ type filter hook output \
                     priority filter; }}; add rule inet lost output ip daddr {PROBER} tcp sport \
                     {CLOSES} tcp flags == ack ip length {{ 40, 52 }} drop"
                ),
            ]);
            return;
        }
        Beside::Dropping => "drop",
        Beside::Rejecting => "reject with tcp reset",
    };
    provider(&["sysctl", "-q", "-w", "net.ipv4.conf.lan.proxy_arp_pvlan=1"]);
    provider(&[
        "nft",
        &format!(
            "add table inet tracked; add chain inet tracked forward {{ type filter hook forward \
             priority filter; }}; add rule inet tracked forward ct state invalid {invalid}"
        ),
    ]);
}

/// Verifies: `reached-apart` holds against a server that answers and
/// closes without reading, on a direct path. Technique: scenario, asked
/// [`ASKED`] times. Oracle: Q-492 and docs/planning/the-prober.md -- the
/// machine's kernel acknowledges the line, which rode the handshake.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_reaches_a_server_that_answers_and_closes_unread_on_a_direct_path() {
    case_asked(
        "a_client_apart_reaches_a_server_that_answers_and_closes_unread_on_a_direct_path",
        "direct-unread",
    );
}

/// Verifies: `reached-apart` holds against a server that reads first, on
/// a direct path. Technique: scenario, asked [`ASKED`] times. Oracle:
/// Q-492.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_reaches_a_server_that_reads_first_on_a_direct_path() {
    case_asked(
        "a_client_apart_reaches_a_server_that_reads_first_on_a_direct_path",
        "direct-read",
    );
}

/// Verifies: `reached-apart` fails behind a provider that answers for the
/// machine and drops what follows the handshake, the server answering and
/// closing unread. Technique: scenario, asked [`ASKED`] times. Oracle:
/// Q-492 -- the case the claim exists for.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_fails_behind_a_provider_that_drops_after_the_handshake_unread() {
    case_asked(
        "a_client_apart_fails_behind_a_provider_that_drops_after_the_handshake_unread",
        "dropping-unread",
    );
}

/// Verifies: `reached-apart` fails behind a provider that answers for the
/// machine and drops what follows the handshake, the server reading
/// first. Technique: scenario, asked [`ASKED`] times. Oracle: Q-492.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_fails_behind_a_provider_that_drops_after_the_handshake_read() {
    case_asked(
        "a_client_apart_fails_behind_a_provider_that_drops_after_the_handshake_read",
        "dropping-read",
    );
}

/// Verifies: `reached-apart` fails where a stand-in rejects the line with
/// a reset, behind each server. Technique: scenario, asked [`ASKED`] times.
/// Oracle: Q-643 -- a reset alone proves nothing arrived.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_fails_where_its_line_is_rejected_with_a_reset_unread() {
    case_asked(
        "a_client_apart_fails_where_its_line_is_rejected_with_a_reset_unread",
        "rejecting-unread",
    );
}

/// As [`a_client_apart_fails_where_its_line_is_rejected_with_a_reset_unread`],
/// the server reading first.
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_fails_where_its_line_is_rejected_with_a_reset_read() {
    case_asked(
        "a_client_apart_fails_where_its_line_is_rejected_with_a_reset_read",
        "rejecting-read",
    );
}

/// Verifies: `reached-apart` holds by the machine's side of the
/// connection where its bare acknowledgement is lost and its program ends
/// the connection unread: the machine's reset acknowledges the line, as the
/// wire carries it. Technique: scenario, asked [`ASKED`] times. Oracle:
/// RFC 9293 section 3.10.7.4 (a reset's acknowledgement is not taken by
/// the stack, but says what its sender received).
#[test]
#[ignore = "an oracle: needs unshare, mount, ip, nft, sysctl, busybox and timeout, and the mechanism stage runs it"]
fn a_client_apart_is_held_by_the_machine_s_reset_where_its_acknowledgement_is_lost() {
    case_asked(
        "a_client_apart_is_held_by_the_machine_s_reset_where_its_acknowledgement_is_lost",
        "acknowledgement-lost",
    );
}
