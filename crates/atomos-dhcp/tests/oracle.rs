// SPDX-License-Identifier: Apache-2.0

//! The client and the codec against the programs they speak with, Debian's
//! as an image installs them (decision 0077), each run in a user, mount and
//! network namespace of the test's own: Kea, the DHCP server an atomos
//! router runs, leasing to the client over a pair of virtual cards from a
//! network namespace of Kea's own -- discovered, renewed from the server,
//! confirmed by INIT-REBOOT, refused for an address of another network,
//! released, and leased on the project's own network with who the machine
//! is --; and busybox's client, whose discovery the codec reads. Each test
//! runs itself again in its namespace: there it is root, and every card is
//! the namespace's.
//!
//! Rapid Commit has no oracle here: trixie's Kea, 2.6, answers it in
//! `DHCPv6` alone (Kea 3.0 brings it to `DHCPv4`), and busybox's server has
//! none.
//!
//! And the server against Kea, the second implementation (decision 0292):
//! the same messages of RFC 2131 section 4.3 sent to Kea on the wire and
//! told `atomos_dhcp::server`, their answers' kinds, destinations and
//! options compared, every difference judged by the clause it lists.

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::process::{Child, Stdio};
use std::sync::{Arc, LazyLock, mpsc};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dhcp::Randomness;
use atomos_dhcp::acd::Authority;
use atomos_dhcp::client::{Client, Configuration, Destination, Input, Loss, Output, Probe};
use atomos_dhcp::datagram::{self, Checksum};
use atomos_dhcp::lease::{Lease, Link, Route};
use atomos_dhcp::message::{self, CLIENT_PORT, Kind, Message, SERVER_PORT};
use atomos_dhcp::option;
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_dhcp::server::{Now, Server};
use atomos_hardware_address::HardwareAddress;
use atomos_publicsuffix::SuffixList;
use atomos_statistics::Sample;
use atomos_syscall::net::{self, AddressFamily, SocketType, eth, sockopt};
use atomos_syscall_process::thread::UnshareFlags;
use atomos_testkit::timeout::Timeout;

use common::server::{BEGIN, OTHER, kept, replies, served_after_probes};
use common::{CARD, Constant, SERVER};

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_DHCP_ORACLE_INSIDE";

/// The bytes of an Ethernet header, and the type that says IPv4 follows.
const ETHERNET: usize = 14;
const IPV4: [u8; 2] = [0x08, 0x00];

/// Kea's configuration: one network, leases of twenty seconds renewed after
/// five, a router named twice -- in option 3, and as the default route of
/// option 121, which a client takes over it (RFC 3442) --, a domain that
/// is a public suffix, which the client refuses, a search list and an MTU.
const KEA: &str = r#"{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "server" ], "dhcp-socket-type": "raw" },
    "lease-database": { "type": "memfile", "persist": false },
    "authoritative": true,
    "valid-lifetime": 20,
    "renew-timer": 5,
    "rebind-timer": 10,
    "subnet4": [
      {
        "id": 1,
        "subnet": "192.0.2.0/24",
        "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
        "option-data": [
          { "name": "routers", "data": "192.0.2.254" },
          { "name": "classless-static-route",
            "data": "10.20.0.0/16 - 192.0.2.1, 0.0.0.0/0 - 192.0.2.1" },
          { "name": "domain-name-servers", "data": "192.0.2.53" },
          { "name": "domain-name", "data": "com" },
          { "name": "domain-search", "data": "example.org, lan.example.org" },
          { "name": "interface-mtu", "data": "1400" }
        ]
      }
    ],
    "loggers": [
      { "name": "kea-dhcp4", "severity": "INFO",
        "output-options": [ { "output": "stdout" } ] }
    ]
  }
}
"#;

/// Runs `inside` as root of a user, mount and network namespace of its
/// own, the pinned programs laid over the machine's: the test `name` runs
/// itself again there.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .arg(Timeout::Start.duration().as_secs().to_string())
        .args([
            "unshare",
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
        ])
        .arg(format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; set -e; {}; mount -t tmpfs tmpfs /run; \
             exec \"$0\" --exact {name} --ignored --nocapture --test-threads=1",
            atomos_testkit::oracle::laid_over()
        ))
        .arg(std::env::current_exe().expect("the test's own binary"))
        .env(INSIDE, "1")
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
    // What a measurement says, for --nocapture to show.
    print!("{said}");
}

/// `program` with `arguments`, which has to succeed.
fn run(program: &str, arguments: &[&str]) {
    let out = atomos_testkit::run::command(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The kernel's randomness.
struct Kernel;

impl Randomness for Kernel {
    fn fill(&mut self, bytes: &mut [u8]) {
        atomos_syscall_process::random::fill(bytes).expect("the kernel's randomness");
    }
}

/// A packet socket that hears every frame of the namespace's cards, held
/// as the standard library's datagram socket -- `recv(2)` and
/// `SO_RCVTIMEO` are the same calls on either -- so that `Uninterrupted`
/// reads it as it reads any (§5d rule 38).
fn packet_socket() -> UdpSocket {
    UdpSocket::from(
        net::socket(AddressFamily::PACKET, SocketType::RAW, Some(eth::ALL))
            .expect("a packet socket, as root of the namespace"),
    )
}

/// A datagram heard on the wire, and the card its frame went to.
struct Carried {
    /// The frame's destination: a card, or every card.
    card: HardwareAddress,
    source: SocketAddrV4,
    destination: SocketAddrV4,
    payload: Vec<u8>,
}

/// The datagram `frame` carries from `from` to `to`, where it is an IPv4
/// frame of UDP between those ports.
fn carried(frame: &[u8], from: u16, to: u16) -> Option<Carried> {
    if frame.get(12..ETHERNET)? != IPV4 {
        return None;
    }
    let card = HardwareAddress(frame.get(..6)?.try_into().ok()?);
    // Kea's and busybox's checksums are their own, computed whole.
    let datagram = datagram::read(frame.get(ETHERNET..)?, Checksum::Ready).ok()?;
    (datagram.source.port() == from && datagram.destination.port() == to).then(|| Carried {
        card,
        source: datagram.source,
        destination: datagram.destination,
        payload: datagram.payload.bytes().to_vec(),
    })
}

/// The next frame `socket` hears before `until`, carrying a datagram from
/// port `from` to port `to`.
fn heard(socket: &UdpSocket, (from, to): (u16, u16), until: Instant) -> Option<Carried> {
    let mut frame = [0u8; 2_048];
    let mut bounded = Uninterrupted::unbounded(socket);
    bounded.set_deadline(Some(until));
    loop {
        match bounded.received(|hearing| hearing.recv(&mut frame)) {
            Ok(length) => {
                if let Some(found) = carried(&frame[..length], from, to) {
                    return Some(found);
                }
            }
            Err(error) if error.kind() == ErrorKind::TimedOut => return None,
            Err(error) => panic!("the wire unread: {}", atomos_error::said(&error)),
        }
    }
}

/// The wire a client speaks over: a datagram socket on its card to send
/// from -- from the unspecified address while the card has none, as RFC
/// 2131 asks --, and the packet socket that hears what Kea answers before
/// the card has the address it is sent to.
struct Wire {
    sending: UdpSocket,
    hearing: UdpSocket,
}

impl Wire {
    fn new() -> Self {
        let sending =
            net::socket(AddressFamily::INET, SocketType::DGRAM, None).expect("a datagram socket");
        sockopt::set_socket_reuseaddr(&sending, true).expect("reused");
        sockopt::set_socket_broadcast(&sending, true).expect("allowed to broadcast");
        sockopt::set_socket_bindtodevice(&sending, Some("client"))
            .expect("bound to the client's card");
        net::bind(
            &sending,
            &SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT),
        )
        .expect("bound to the client's port");
        let sending = UdpSocket::from(sending);
        Self {
            sending,
            hearing: packet_socket(),
        }
    }

    fn send(&self, message: &Message, to: Destination) {
        let address = match to {
            Destination::Broadcast => Ipv4Addr::BROADCAST,
            Destination::Server(server) => server,
        };
        self.sending
            .send_to(&message.bytes(), SocketAddrV4::new(address, SERVER_PORT))
            .expect("sent");
    }
}

/// A client of `configuration` and what it did, driven over the wire.
struct Driven<'a> {
    client: Client,
    wire: &'a Wire,
    random: Kernel,
    began: Instant,
    wake: Option<Duration>,
    /// Each message sent, by kind, and where to.
    sent: Vec<(Kind, Destination)>,
    /// When each was sent.
    sent_at: Vec<Instant>,
    /// Each message of Kea's heard, by kind.
    heard: Vec<Kind>,
    /// Each probe asked, by authority.
    probed: Vec<Authority>,
    /// Why each message not taken was not.
    ignored: Vec<String>,
}

impl<'a> Driven<'a> {
    fn new(configuration: Configuration, wire: &'a Wire, began: Instant) -> Self {
        Self {
            client: Client::new(configuration),
            wire,
            random: Kernel,
            began,
            wake: None,
            sent: Vec::new(),
            sent_at: Vec::new(),
            heard: Vec::new(),
            probed: Vec::new(),
            ignored: Vec::new(),
        }
    }

    /// `input` given, and the client driven -- its messages sent, Kea's
    /// heard, its wakes kept, every probe found clear, its address put on
    /// the card and taken off it -- until it says what `wanted` takes.
    fn until(&mut self, input: Input, wanted: impl Fn(&Output) -> bool) -> Output {
        let deadline = Instant::now() + Timeout::Answer.duration();
        let mut inputs = VecDeque::from([input]);
        let mut found = None;
        loop {
            while let Some(input) = inputs.pop_front() {
                let now = self.began.elapsed();
                for output in self.client.step(now, input, &mut self.random) {
                    match &output {
                        Output::Send { message, to } => {
                            self.wire.send(message, *to);
                            self.sent.push((message.kind, *to));
                            self.sent_at.push(Instant::now());
                        }
                        Output::Wake(at) => self.wake = Some(*at),
                        Output::Probe { authority, .. } => {
                            self.probed.push(*authority);
                            inputs.push_back(Input::Probed(Probe::Clear));
                        }
                        Output::Bound(lease) | Output::Renewed(lease) => {
                            let address = format!("{}/{}", lease.address, lease.prefix_length);
                            run("ip", &["address", "replace", &address, "dev", "client"]);
                        }
                        Output::Lost { .. } => run("ip", &["address", "flush", "dev", "client"]),
                        Output::Ignored(why) => self.ignored.push(why.clone()),
                        Output::Unanswered => {}
                    }
                    // The step's every output done first: its wake among
                    // them.
                    if found.is_none() && wanted(&output) {
                        found = Some(output);
                    }
                }
            }
            if let Some(output) = found {
                return output;
            }
            assert!(
                Instant::now() < deadline,
                "the client said nothing wanted: sent {:?}, heard {:?}, ignored {:?}; Kea \
                 said:\n{}",
                self.sent,
                self.heard,
                self.ignored,
                kea_said()
            );
            let woken = self
                .wake
                .map_or(deadline, |wake| self.began + wake)
                .min(deadline);
            if let Some(found) = heard(&self.wire.hearing, (SERVER_PORT, CLIENT_PORT), woken) {
                let message = message::read(&found.payload).expect("Kea's message read");
                self.heard.push(message.kind);
                inputs.push_back(Input::Received(message));
            } else {
                self.wake = None;
                inputs.push_back(Input::Woken);
            }
        }
    }
}

/// Debian's Public Suffix List, read once.
static SUFFIXES: LazyLock<Arc<SuffixList>> = LazyLock::new(|| {
    Arc::new(
        atomos_publicsuffix::read(
            &std::fs::read_to_string(atomos_publicsuffix::DEBIAN)
                .expect("Debian's Public Suffix List"),
        )
        .expect("Debian's list read"),
    )
});

/// The client of the card as a guest of a foreign network, remembering
/// `remembered`.
fn guest(remembered: Option<Ipv4Addr>) -> Configuration {
    Configuration {
        hardware: CARD,
        standing: Standing::Foreign,
        link: Link {
            most_mtu: 1500,
            ipv6: true,
            way_out: true,
        },
        suffixes: Arc::clone(&SUFFIXES),
        remembered,
    }
}

/// The lease `output` binds or renews.
fn lease_of(output: Output) -> Lease {
    match output {
        Output::Bound(lease) | Output::Renewed(lease) => lease,
        other => panic!("no lease: {other:?}"),
    }
}

/// Kea of `configuration` started in a network namespace of its own on the
/// card `server`, the other end of the card `client` in the test's, which
/// carries the card's address the tests use. The namespace is a thread's
/// own, which starts Kea in it: a program a thread starts is in the
/// thread's network namespace, and holds it for as long as it runs.
///
/// Each end transmits before anything is sent out of it
/// (`atomos_testkit::card::transmitting`): `client`, brought up first, is
/// the end whose queue the kernel's link watch gives, a moment after it
/// says `IFF_RUNNING`, and the client's first discovery goes out of it;
/// `server`, brought up second, has its queue at once, and its state up is
/// what Kea opens its sockets on -- a card not running at Kea's start is one
/// Kea never serves.
fn kea(configuration: &'static str) -> Child {
    run("ip", &["link", "set", "lo", "up"]);
    let (thread_said, its_thread) = mpsc::channel();
    let (wired, wire_made) = mpsc::channel::<()>();
    let serving = std::thread::spawn(move || {
        atomos_syscall_process::thread::unshare(UnshareFlags::NEWNET)
            .expect("Kea's network namespace");
        let thread = atomos_syscall::thread::gettid().expect("the thread's ID");
        thread_said
            .send(thread.as_raw_nonzero())
            .expect("the test waits");
        wire_made
            .recv_timeout(Timeout::Answer.duration())
            .expect("the wire made");
        run("ip", &["link", "set", "lo", "up"]);
        run("ip", &["address", "add", "192.0.2.1/24", "dev", "server"]);
        run("ip", &["link", "set", "server", "up"]);
        atomos_testkit::card::transmitting("server").unwrap_or_else(|error| {
            panic!("Kea's card: {}", atomos_error::said(&error));
        });
        std::fs::write("/run/kea-dhcp4.conf", configuration).expect("Kea's configuration written");
        atomos_testkit::run::command("kea-dhcp4")
            .args(["-c", "/run/kea-dhcp4.conf"])
            .env("KEA_LOCKFILE_DIR", "none")
            .env("KEA_PIDFILE_DIR", "/run")
            .stdout(Stdio::from(
                std::fs::File::create("/run/kea.out").expect("Kea's output"),
            ))
            .stderr(Stdio::from(
                std::fs::File::create("/run/kea.err").expect("Kea's errors"),
            ))
            .spawn()
            .expect("Kea started")
    });
    let thread = its_thread
        .recv_timeout(Timeout::Answer.duration())
        .expect("Kea's namespace made")
        .to_string();
    run(
        "ip",
        &[
            "link",
            "add",
            "client",
            "address",
            "52:54:00:12:34:56",
            "type",
            "veth",
            "peer",
            "name",
            "server",
            "netns",
            &thread,
        ],
    );
    run("ip", &["link", "set", "client", "up"]);
    wired.send(()).expect("Kea's thread waits");
    atomos_testkit::card::transmitting("client").unwrap_or_else(|error| {
        panic!("the client's card: {}", atomos_error::said(&error));
    });
    let server = serving.join().expect("Kea started in its namespace");
    // Listening once it says it started, its sockets open before.
    let until = Instant::now() + Timeout::Start.duration();
    while !kea_said().contains("DHCP4_STARTED ") {
        assert!(Instant::now() < until, "Kea never started:\n{}", kea_said());
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): Kea's DHCP4_STARTED line, its log file read again \
                      every 10 ms; the event it should wait on instead: the line read from Kea's \
                      output pipe as it writes it"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
    server
}

/// What Kea logged, and wrote besides.
fn kea_said() -> String {
    ["/run/kea.out", "/run/kea.err"]
        .iter()
        .map(|path| std::fs::read_to_string(path).unwrap_or_default())
        .collect()
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4 and ip, and unshare, and the mechanism stage runs it"]
fn kea_leases_to_the_client_renews_confirms_refuses_and_takes_its_release() {
    namespaced(
        "kea_leases_to_the_client_renews_confirms_refuses_and_takes_its_release",
        kea_leases,
    );
}

/// [`kea_leases_to_the_client_renews_confirms_refuses_and_takes_its_release`]
/// inside its namespace.
fn kea_leases() {
    let mut server = kea(KEA);
    let wire = Wire::new();
    let began = Instant::now();
    let pool = Ipv4Addr::new(192, 0, 2, 100)..=Ipv4Addr::new(192, 0, 2, 199);

    let (mut first, lease) = bound_by_kea(&wire, began);

    // Renewed from Kea, by unicast from the address, after T1 -- five
    // seconds, brought forward at random by a twentieth at most.
    let renewed =
        lease_of(first.until(Input::Woken, |output| matches!(output, Output::Renewed(_))));
    assert_eq!(renewed.address, lease.address);
    assert!(
        first
            .sent
            .contains(&(Kind::Request, Destination::Server(SERVER))),
        "{:?}",
        first.sent
    );
    assert!(renewed.acquired >= lease.acquired + Duration::from_millis(4_750));

    // INIT-REBOOT of the address held: confirmed, the address probed as
    // one a server confirmed.
    let mut rebooted = Driven::new(guest(Some(lease.address)), &wire, began);
    let confirmed =
        lease_of(rebooted.until(Input::Started, |output| matches!(output, Output::Bound(_))));
    assert_eq!(confirmed.address, lease.address);
    assert_eq!(rebooted.sent, [(Kind::Request, Destination::Broadcast)]);
    // Remembered, not held: probed as any server's.
    assert_eq!(rebooted.probed, [Authority::Learnt]);

    // INIT-REBOOT of an address of another network: refused by the
    // authoritative Kea, and a discovery after it.
    let mut moved = Driven::new(guest(Some(Ipv4Addr::new(198, 51, 100, 7))), &wire, began);
    let again = lease_of(moved.until(Input::Started, |output| matches!(output, Output::Bound(_))));
    assert_eq!(
        moved.heard,
        [Kind::Nak, Kind::Offer, Kind::Ack],
        "{}",
        kea_said()
    );
    assert!(pool.contains(&again.address));

    // Released to Kea, which frees it.
    let lost = moved.until(Input::Released, |output| {
        matches!(output, Output::Lost { .. })
    });
    assert_eq!(
        lost,
        Output::Lost {
            address: again.address,
            loss: Loss::Released
        }
    );
    assert_eq!(
        moved.sent.last(),
        Some(&(Kind::Release, Destination::Server(SERVER)))
    );
    let until = Instant::now() + Timeout::Answer.duration();
    while !kea_said().contains("DHCP4_RELEASE ") {
        assert!(
            Instant::now() < until,
            "Kea took no release:\n{}",
            kea_said()
        );
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): Kea's DHCP4_RELEASE line, its log file read again \
                      every 50 ms; the event it should wait on instead: the line read from Kea's \
                      output pipe as it writes it"
        )]
        std::thread::sleep(Duration::from_millis(50));
    }

    // On the project's own network: the identity the machine has there,
    // and its host name, which Kea takes; Rapid Commit offered, and Kea,
    // which has none for DHCPv4, answering in four messages.
    let mut own = Driven::new(
        Configuration {
            standing: Standing::Own {
                proof: Proof::ServerCertificate([7; 32]),
                identity: Identity {
                    association: 1,
                    duid: vec![0, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                    host_name: "desk".to_owned(),
                },
            },
            ..guest(None)
        },
        &wire,
        began,
    );
    let ours = lease_of(own.until(Input::Started, |output| matches!(output, Output::Bound(_))));
    assert!(pool.contains(&ours.address));
    assert_eq!(own.heard, [Kind::Offer, Kind::Ack]);
    server.kill().expect("Kea stopped, its namespace with it");
    let _ = server.wait();
}

/// A client discovered and bound by Kea, as the policy takes Kea's
/// options; and its lease.
fn bound_by_kea(wire: &Wire, began: Instant) -> (Driven<'_>, Lease) {
    let pool = Ipv4Addr::new(192, 0, 2, 100)..=Ipv4Addr::new(192, 0, 2, 199);
    let mut first = Driven::new(guest(None), wire, began);
    let lease = lease_of(first.until(Input::Started, |output| matches!(output, Output::Bound(_))));
    assert_eq!(
        first.sent,
        [
            (Kind::Discover, Destination::Broadcast),
            (Kind::Request, Destination::Broadcast)
        ],
        "{}",
        kea_said()
    );
    assert_eq!(first.heard, [Kind::Offer, Kind::Ack]);
    assert_eq!(first.probed, [Authority::Learnt]);
    assert!(pool.contains(&lease.address), "{lease:?}");
    assert_eq!(lease.prefix_length, 24);
    assert_eq!(lease.server, SERVER);
    // Option 121's default over option 3's router.
    assert_eq!(lease.router, Some(SERVER));
    assert!(lease.routes.contains(&Route {
        destination: Ipv4Addr::new(10, 20, 0, 0),
        length: 16,
        router: Some(SERVER),
    }));
    assert_eq!(lease.name_servers, [Ipv4Addr::new(192, 0, 2, 53)]);
    assert_eq!(lease.mtu, Some(1_400));
    // A public suffix is no domain a client takes; the search list is
    // read as Kea writes it.
    assert_eq!(lease.domain, None);
    assert!(
        lease
            .left_out
            .iter()
            .any(|left| left.code == option::DOMAIN_NAME),
        "{lease:?}"
    );
    assert_eq!(
        lease
            .search
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["example.org", "lan.example.org"]
    );
    (first, lease)
}

#[test]
#[ignore = "an oracle: needs the pinned busybox and ip, and unshare, and the mechanism stage runs it"]
fn busybox_s_discovery_is_read_by_the_codec() {
    namespaced(
        "busybox_s_discovery_is_read_by_the_codec",
        busybox_discovers,
    );
}

/// [`busybox_s_discovery_is_read_by_the_codec`] inside its namespace.
fn busybox_discovers() {
    run(
        "ip",
        &[
            "link",
            "add",
            "client",
            "address",
            "52:54:00:12:34:56",
            "type",
            "veth",
            "peer",
            "name",
            "server",
        ],
    );
    run("ip", &["link", "set", "client", "up"]);
    run("ip", &["link", "set", "server", "up"]);
    let hearing = packet_socket();
    let mut client = atomos_testkit::run::command("busybox")
        .args([
            "udhcpc",
            "-i",
            "client",
            "-n",
            "-q",
            "-t",
            "2",
            "-T",
            "1",
            "-s",
            "/bin/true",
            "-x",
            "hostname:desk",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("busybox's client started");
    let found = heard(
        &hearing,
        (CLIENT_PORT, SERVER_PORT),
        Instant::now() + Timeout::Answer.duration(),
    );
    let _ = client.kill();
    let _ = client.wait();
    let found = found.expect("busybox's discovery heard");
    assert_eq!(
        found.source,
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT)
    );
    assert_eq!(
        found.destination,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, SERVER_PORT)
    );
    assert_eq!(found.card, HardwareAddress::BROADCAST);
    let discovery = message::read(&found.payload).expect("busybox's discovery read");
    assert_eq!(discovery.kind, Kind::Discover);
    assert_eq!(discovery.hardware, CARD);
    assert_eq!(
        discovery.options.get(option::HOST_NAME),
        Some(b"desk".as_slice())
    );
    assert_eq!(
        discovery.options.client_identifier(),
        Some([1, 0x52, 0x54, 0x00, 0x12, 0x34, 0x56].as_slice())
    );
    assert!(discovery.options.contains(option::PARAMETER_REQUEST_LIST));
    // Written again by the codec, it reads back the same.
    assert_eq!(message::read(&discovery.bytes()), Ok(discovery));
}

#[test]
#[ignore = "a measurement: run it with --ignored when measurement 0126 is taken again, alone"]
fn time_to_an_address_from_kea() {
    namespaced("time_to_an_address_from_kea", time_to_an_address);
}

/// How many acquisitions each way is measured by.
const ACQUISITIONS: usize = 40;

/// [`time_to_an_address_from_kea`] inside its namespace: the time from a
/// client's start to its lease bound, by discovery and by INIT-REBOOT, of
/// this crate's client and of busybox's -- each lease released after it, so
/// that the next is acquired anew -- said as the median and the slowest.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn time_to_an_address() {
    let mut server = kea(KEA);
    let wire = Wire::new();
    let began = Instant::now();
    let mut discovered = Vec::new();
    let mut exchanged = Vec::new();
    let mut rebooted = Vec::new();
    for _ in 0..ACQUISITIONS {
        let started = Instant::now();
        let mut client = Driven::new(guest(None), &wire, began);
        let lease =
            lease_of(client.until(Input::Started, |output| matches!(output, Output::Bound(_))));
        discovered.push(started.elapsed());
        exchanged.push(client.sent_at[0].elapsed());
        let started = Instant::now();
        let mut again = Driven::new(guest(Some(lease.address)), &wire, began);
        lease_of(again.until(Input::Started, |output| matches!(output, Output::Bound(_))));
        rebooted.push(started.elapsed());
        again.until(Input::Released, |output| {
            matches!(output, Output::Lost { .. })
        });
    }
    let mut busybox = Vec::new();
    for _ in 0..ACQUISITIONS {
        let started = Instant::now();
        let done = atomos_testkit::run::command("busybox")
            .args([
                "udhcpc",
                "-i",
                "client",
                "-n",
                "-q",
                "-R",
                "-t",
                "5",
                "-T",
                "1",
                "-s",
                "/bin/true",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("busybox's client ran");
        assert!(done.success(), "busybox's client found no lease");
        busybox.push(started.elapsed());
    }
    for (what, times) in [
        ("atomos-dhcp, discovered", discovered),
        ("atomos-dhcp, from its discovery sent", exchanged),
        ("atomos-dhcp, INIT-REBOOT", rebooted),
        ("busybox udhcpc, discovered and released", busybox),
    ] {
        let milliseconds: Vec<f64> = times
            .iter()
            .map(|time| time.as_secs_f64() * 1_000.0)
            .collect();
        let sample = Sample::new(&milliseconds).expect("acquisitions");
        println!(
            "{what}: median {:.1} ms, fastest {:.1} ms, slowest {:.1} ms over {}",
            sample.median(),
            sample.least(),
            sample.most(),
            sample.count()
        );
    }
    server.kill().expect("Kea stopped, its namespace with it");
    let _ = server.wait();
}

/// Kea as the differential's second implementation of the server: the
/// network of the server's tests (`common::server::network`) -- 192.0.2.0/24,
/// the server's own address the router, the resolver and the clock, the
/// domain `office.example`, leases of twelve hours renewed at a half and
/// rebound at seven eighths --, its pool the range's normal part, and the
/// network's authority, as Kea served an atomos router (`authoritative`).
/// One thread, so that Kea answers in the order it is asked and the fence
/// after a message tells that message's answer is out.
const KEA_SERVING: &str = r#"{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "server" ], "dhcp-socket-type": "raw" },
    "lease-database": { "type": "memfile", "persist": false },
    "multi-threading": { "enable-multi-threading": false },
    "authoritative": true,
    "valid-lifetime": 43200,
    "renew-timer": 21600,
    "rebind-timer": 37800,
    "subnet4": [
      {
        "id": 1,
        "subnet": "192.0.2.0/24",
        "pools": [ { "pool": "192.0.2.100 - 192.0.2.134" } ],
        "option-data": [
          { "name": "routers", "data": "192.0.2.1" },
          { "name": "domain-name-servers", "data": "192.0.2.1" },
          { "name": "domain-name", "data": "office.example" },
          { "name": "ntp-servers", "data": "192.0.2.1" }
        ]
      }
    ],
    "loggers": [
      { "name": "kea-dhcp4", "severity": "INFO",
        "output-options": [ { "output": "stdout" } ] }
    ]
  }
}
"#;

/// Where an answer went (RFC 2131, section 4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum To {
    /// Every card, the limited broadcast address.
    Broadcast,
    /// The asking card, at the address the answer gives it (`yiaddr`).
    Given,
    /// The asking card, at the address it holds (`ciaddr`).
    Held,
    /// Anywhere else: the card and the address.
    Elsewhere(HardwareAddress, Ipv4Addr),
}

impl To {
    /// Where `answer` to `asked` went, sent to the card `card` at
    /// `address`.
    fn of(card: HardwareAddress, address: Ipv4Addr, answer: &Message, asked: &Message) -> Self {
        if card == HardwareAddress::BROADCAST && address == Ipv4Addr::BROADCAST {
            Self::Broadcast
        } else if card == asked.hardware
            && !address.is_unspecified()
            && address == answer.your_address
        {
            Self::Given
        } else if card == asked.hardware
            && !address.is_unspecified()
            && address == asked.client_address
        {
            Self::Held
        } else {
            Self::Elsewhere(card, address)
        }
    }
}

/// What one implementation answered a message with.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Answered {
    /// Nothing.
    Nothing,
    /// An answer: its kind, where it went and the codes of its options.
    Sent {
        message: Message,
        to: To,
        options: BTreeSet<u8>,
    },
}

impl Answered {
    /// `answer` to `asked`, sent to the card `card` at `address`.
    fn of(answer: Message, (card, address): (HardwareAddress, Ipv4Addr), asked: &Message) -> Self {
        let to = To::of(card, address, &answer, asked);
        let options = answer.options.codes().collect();
        Self::Sent {
            message: answer,
            to,
            options,
        }
    }

    /// Its kind, where it answered.
    fn kind(&self) -> Option<Kind> {
        match self {
            Self::Nothing => None,
            Self::Sent { message, .. } => Some(message.kind),
        }
    }

    /// The address it gives, where it answered with one.
    fn given(&self) -> Option<Ipv4Addr> {
        match self {
            Self::Sent { message, .. } if !message.your_address.is_unspecified() => {
                Some(message.your_address)
            }
            Self::Nothing | Self::Sent { .. } => None,
        }
    }
}

/// How Kea's answer to a message and the server's differ.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Difference {
    /// In kind, or one answered and the other did not.
    Kind {
        kea: Option<Kind>,
        ours: Option<Kind>,
    },
    /// In where it went.
    To { kea: To, ours: To },
    /// In the options it carries: those of Kea's alone, and the server's.
    Options { kea: Vec<u8>, ours: Vec<u8> },
    /// In the values of options both carry: their codes.
    Values(Vec<u8>),
}

/// How `kea` and `ours` differ: in kind, or -- of one kind -- in where
/// each went, the options each carries and the values of those both
/// carry.
fn differences(kea: &Answered, ours: &Answered) -> Vec<Difference> {
    let (
        Answered::Sent {
            message: theirs,
            to: kea_to,
            options: kea_options,
        },
        Answered::Sent {
            message: mine,
            to: our_to,
            options: our_options,
        },
    ) = (kea, ours)
    else {
        return (kea.kind() != ours.kind())
            .then_some(Difference::Kind {
                kea: kea.kind(),
                ours: ours.kind(),
            })
            .into_iter()
            .collect();
    };
    if theirs.kind != mine.kind {
        return vec![Difference::Kind {
            kea: Some(theirs.kind),
            ours: Some(mine.kind),
        }];
    }
    let mut found = Vec::new();
    if kea_to != our_to {
        found.push(Difference::To {
            kea: *kea_to,
            ours: *our_to,
        });
    }
    if kea_options != our_options {
        found.push(Difference::Options {
            kea: kea_options.difference(our_options).copied().collect(),
            ours: our_options.difference(kea_options).copied().collect(),
        });
    }
    let unlike: Vec<u8> = kea_options
        .intersection(our_options)
        .copied()
        .filter(|code| theirs.options.get(*code) != mine.options.get(*code))
        .collect();
    if !unlike.is_empty() {
        found.push(Difference::Values(unlike));
    }
    found
}

/// Every difference between Kea and the server the differential expects,
/// by the step it is met at, each with the clause that decides it: where
/// the RFC decides, the server follows it and Kea departs; where decision
/// 0292 decides, the server departs on purpose, as written there.
fn departures() -> Vec<(&'static str, Difference, &'static str)> {
    // A refusal's Message option: Kea sends none.
    let message = || Difference::Options {
        kea: Vec::new(),
        ours: vec![option::MESSAGE],
    };
    // A refusal broadcast: Kea addresses its frame to the card the request
    // came from alone -- not the card the request names, for a client
    // behind another's card.
    let broadcast = || Difference::To {
        kea: To::Elsewhere(CARD, Ipv4Addr::BROADCAST),
        ours: To::Broadcast,
    };
    let every_card = "RFC 2131, section 4.1: a DHCPNAK is broadcast to 0xffffffff, which RFC 894 \
                      maps to the Ethernet broadcast address; Kea sends it to one card";
    vec![
        (
            "INIT-REBOOT on another network",
            message(),
            "RFC 2131, Table 3: a DHCPNAK SHOULD carry a Message",
        ),
        ("INIT-REBOOT on another network", broadcast(), every_card),
        (
            "INIT-REBOOT of a client without a record on another network",
            broadcast(),
            every_card,
        ),
        (
            "INFORM",
            Difference::Options {
                kea: Vec::new(),
                ours: vec![option::SUBNET_MASK],
            },
            "RFC 2131, section 4.3.5: an answer to an inform carries the parameters section \
             4.3.1 selects, and RFC 2132, section 9.8, those the client asks for -- its mask \
             among them; Kea leaves the mask out",
        ),
        (
            "INIT-REBOOT of a client without a record on the right network",
            Difference::Kind {
                kea: Some(Kind::Nak),
                ours: None,
            },
            "RFC 2131, section 4.3.2: a server without a record of the client MUST remain \
             silent; Kea's `authoritative` refuses",
        ),
        (
            "INIT-REBOOT of a client without a record on another network",
            message(),
            "RFC 2131, Table 3: a DHCPNAK SHOULD carry a Message",
        ),
        (
            "INIT-REBOOT of a known client for another free address",
            Difference::Kind {
                kea: Some(Kind::Nak),
                ours: Some(Kind::Ack),
            },
            "decision 0292, point 1 (dhcp-1, D-20261231-1108-3): a written departure from \
             RFC 2131, section 4.3.2's SHOULD, every client keeping its address",
        ),
    ]
}

/// A difference met at a step, by the step's name.
type Met<'a> = (&'a str, Difference);

/// Of `met` -- each step's differences --, those no departure lists, and
/// the departures not met: both none where the two implementations differ
/// exactly where the clauses say.
fn judged<'a>(
    met: &[Met<'a>],
    listed: &[(&'a str, Difference, &'a str)],
) -> (Vec<Met<'a>>, Vec<Met<'a>>) {
    let unlisted = met
        .iter()
        .filter(|(step, found)| {
            !listed
                .iter()
                .any(|(at, difference, _)| at == step && difference == found)
        })
        .cloned()
        .collect();
    let unmet = listed
        .iter()
        .filter(|(at, difference, _)| {
            !met.iter()
                .any(|(step, found)| at == step && difference == found)
        })
        .map(|(at, difference, _)| (*at, difference.clone()))
        .collect();
    (unlisted, unmet)
}

/// What a client of one implementation holds: the address last offered it,
/// and the address it holds.
#[derive(Debug, Clone, Copy)]
struct Held {
    offered: Ipv4Addr,
    held: Ipv4Addr,
}

impl Held {
    /// `answered` taken: an offer's address, or an acknowledgement's.
    fn take(&mut self, answered: &Answered) {
        match (answered.kind(), answered.given()) {
            (Some(Kind::Offer), Some(given)) => self.offered = given,
            (Some(Kind::Ack), Some(given)) => self.held = given,
            _ => {}
        }
    }
}

/// One step of the differential: what it is; the message a client of an
/// implementation holding what `Held` says sends, given an address of the
/// pool neither implementation gave the known client, nor any other; whether
/// it is unicast to the server; and whether it is sent from the address the
/// client holds.
struct Step {
    name: &'static str,
    asked: fn(&Held, Ipv4Addr) -> Message,
    unicast: bool,
    from_held: bool,
}

/// An address of another network.
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

/// A message of `kind` from `card`, its identifier the one a client of
/// the card sends (RFC 2132, section 9.14: the card's type and address) and
/// its Parameter Request List the network's options, as a client asks.
fn client_message(card: HardwareAddress, kind: Kind, options: &[(u8, &[u8])]) -> Message {
    let mut message = Message::new(kind, 0, card);
    message
        .options
        .insert(option::CLIENT_IDENTIFIER, [&[1][..], &card.0[..]].concat());
    message.options.insert(
        option::PARAMETER_REQUEST_LIST,
        vec![
            option::SUBNET_MASK,
            option::ROUTER,
            option::DOMAIN_NAME_SERVER,
            option::DOMAIN_NAME,
            option::NTP_SERVERS,
        ],
    );
    for (code, value) in options {
        message.options.insert(*code, value.to_vec());
    }
    message
}

/// A request in INIT-REBOOT from `card` for `address`.
fn rebooting(card: HardwareAddress, address: Ipv4Addr) -> Message {
    client_message(
        card,
        Kind::Request,
        &[(option::REQUESTED_ADDRESS, &address.octets())],
    )
}

/// A message of `kind` from the known client about the address `held` it
/// holds, in `ciaddr`, naming the server where `named`.
fn holding_message(held: Ipv4Addr, kind: Kind, named: bool) -> Message {
    let mut message = client_message(CARD, kind, &[]);
    if named {
        message
            .options
            .insert(option::SERVER_IDENTIFIER, SERVER.octets().to_vec());
    }
    message.client_address = held;
    message
}

/// The differential's steps: RFC 2131 section 4.3's messages -- a
/// discovery, a request in each of its four states, an inform, a release
/// and a decline --, and INIT-REBOOT on the right and on another network,
/// from a client each implementation has a record of, [`CARD`]'s, and
/// from one neither has, [`OTHER`]'s.
fn steps() -> Vec<Step> {
    leasing().into_iter().chain(holding()).collect()
}

/// The steps of [`steps`] until the known client holds its address: its
/// discoveries, its selection and INIT-REBOOT in its four cases.
fn leasing() -> Vec<Step> {
    vec![
        Step {
            name: "DISCOVER",
            asked: |_, _| client_message(CARD, Kind::Discover, &[]),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "DISCOVER asking for a broadcast",
            asked: |_, _| {
                let mut discover = client_message(CARD, Kind::Discover, &[]);
                discover.broadcast = true;
                discover
            },
            unicast: false,
            from_held: false,
        },
        Step {
            name: "REQUEST in SELECTING",
            asked: |held, _| {
                client_message(
                    CARD,
                    Kind::Request,
                    &[
                        (option::REQUESTED_ADDRESS, &held.offered.octets()),
                        (option::SERVER_IDENTIFIER, &SERVER.octets()),
                    ],
                )
            },
            unicast: false,
            from_held: false,
        },
        Step {
            name: "INIT-REBOOT of the address held",
            asked: |held, _| rebooting(CARD, held.held),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "INIT-REBOOT on another network",
            asked: |_, _| rebooting(CARD, ELSEWHERE),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "INIT-REBOOT of a client without a record on the right network",
            asked: |_, spare| rebooting(OTHER, spare),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "INIT-REBOOT of a client without a record on another network",
            asked: |_, _| rebooting(OTHER, ELSEWHERE),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "INIT-REBOOT of a known client for another free address",
            asked: |_, spare| rebooting(CARD, spare),
            unicast: false,
            from_held: false,
        },
    ]
}

/// The steps of [`steps`] once the known client holds its address: a
/// renewal, a rebinding, an inform and a release from that address; then
/// a lease again, and its decline.
fn holding() -> Vec<Step> {
    vec![
        Step {
            name: "REQUEST in RENEWING",
            asked: |held, _| holding_message(held.held, Kind::Request, false),
            unicast: true,
            from_held: true,
        },
        Step {
            name: "REQUEST in REBINDING",
            asked: |held, _| holding_message(held.held, Kind::Request, false),
            unicast: false,
            from_held: true,
        },
        Step {
            name: "INFORM",
            asked: |held, _| holding_message(held.held, Kind::Inform, false),
            unicast: false,
            from_held: true,
        },
        Step {
            name: "RELEASE",
            asked: |held, _| holding_message(held.held, Kind::Release, true),
            unicast: true,
            from_held: true,
        },
        Step {
            name: "DISCOVER after the release",
            asked: |_, _| client_message(CARD, Kind::Discover, &[]),
            unicast: false,
            from_held: false,
        },
        Step {
            name: "REQUEST in SELECTING after the release",
            asked: |held, _| {
                client_message(
                    CARD,
                    Kind::Request,
                    &[
                        (option::REQUESTED_ADDRESS, &held.offered.octets()),
                        (option::SERVER_IDENTIFIER, &SERVER.octets()),
                    ],
                )
            },
            unicast: false,
            from_held: false,
        },
        Step {
            name: "DECLINE",
            asked: |held, _| {
                client_message(
                    CARD,
                    Kind::Decline,
                    &[
                        (option::REQUESTED_ADDRESS, &held.held.octets()),
                        (option::SERVER_IDENTIFIER, &SERVER.octets()),
                    ],
                )
            },
            unicast: false,
            from_held: false,
        },
    ]
}

/// The card a fence is sent from: no client of the differential's.
const FENCE: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0xfe, 0xfe, 0xfe]);

/// `asked` sent to Kea -- by unicast to it where `unicast`, else by
/// broadcast -- and what it answered: whatever Kea sent in the
/// transaction before it answered the fence sent after it, an inform of
/// its own transaction, `fence`. Kea of one thread answers in the order it
/// is asked, so the fence's answer tells that the message's is out, where
/// there is one: an answer that never comes is waited for no longer.
fn asked_of_kea(wire: &Wire, asked: &Message, unicast: bool, fence: u32) -> Answered {
    let to = if unicast {
        Destination::Server(SERVER)
    } else {
        Destination::Broadcast
    };
    wire.send(asked, to);
    let mut inform = Message::new(Kind::Inform, fence, FENCE);
    inform.client_address = Ipv4Addr::new(192, 0, 2, 250);
    wire.send(&inform, Destination::Broadcast);
    let until = Instant::now() + Timeout::Answer.duration();
    let mut answered = Answered::Nothing;
    loop {
        let found = heard(&wire.hearing, (SERVER_PORT, CLIENT_PORT), until).unwrap_or_else(|| {
            panic!(
                "Kea answered no fence after {:?}:\n{}",
                asked.kind,
                kea_said()
            )
        });
        let answer = message::read(&found.payload).expect("Kea's message read");
        if answer.transaction == fence {
            return answered;
        }
        if answer.transaction == asked.transaction {
            assert_eq!(answered, Answered::Nothing, "Kea answered twice");
            answered = Answered::of(answer, (found.card, *found.destination.ip()), asked);
        }
    }
}

/// `asked` told the server at `now`, every probe it sends unanswered, as
/// on a link where nobody holds the address: what it answered, and the
/// time its probes ended at.
fn asked_of_the_server(server: &mut Server, now: Now, asked: &Message) -> (Answered, Now) {
    let out = server.step(
        now,
        atomos_dhcp::server::Input::Received(asked.clone()),
        &mut Constant(0),
    );
    let (out, now) = served_after_probes(server, now, out, &BTreeMap::new());
    let answered = match replies(&out).as_slice() {
        [] => Answered::Nothing,
        [reply] => Answered::of(
            reply.message.clone(),
            (reply.to.hardware, reply.to.address),
            asked,
        ),
        more => panic!("the server answered {} times: {out:?}", more.len()),
    };
    (answered, now)
}

/// Verifies: REQ-DHCP-9, REQ-DHCP-5, REQ-DHCP-6, REQ-DHCP-8. Technique:
/// differential. Oracle: reference (Kea 2.6, Debian's, pinned), each
/// difference judged by the clause [`departures`] names.
#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4 and ip, and unshare, and the mechanism stage runs it"]
fn kea_and_the_server_answer_alike_but_where_a_clause_decides() {
    namespaced(
        "kea_and_the_server_answer_alike_but_where_a_clause_decides",
        answer_alike,
    );
}

/// [`kea_and_the_server_answer_alike_but_where_a_clause_decides`] inside
/// its namespace: each step's message sent to Kea on the wire and told
/// the server, the same but for the addresses each gave the client, and
/// the answers compared -- their kind, where they went and the codes of
/// their options.
fn answer_alike() {
    let mut kea_process = kea(KEA_SERVING);
    let wire = Wire::new();
    let mut server = kept(Vec::new());
    let mut now = BEGIN;
    let unheld = Held {
        offered: Ipv4Addr::UNSPECIFIED,
        held: Ipv4Addr::UNSPECIFIED,
    };
    let (mut theirs, mut ours) = (unheld, unheld);
    let mut met = Vec::new();
    for (index, step) in steps().iter().enumerate() {
        // An address of the pool neither gave the known client, and no
        // other client holds: the first past every address either did.
        let spare = (100..=134)
            .map(|last| Ipv4Addr::new(192, 0, 2, last))
            .find(|address| {
                ![theirs.offered, theirs.held, ours.offered, ours.held].contains(address)
            })
            .expect("a spare address");
        let transaction = 0x0d1f_0000 + u32::try_from(index).expect("few steps");
        let mut kea_asked = (step.asked)(&theirs, spare);
        kea_asked.transaction = transaction;
        let mut our_asked = (step.asked)(&ours, spare);
        our_asked.transaction = transaction;
        if step.from_held {
            let address = format!("{}/24", theirs.held);
            run("ip", &["address", "replace", &address, "dev", "client"]);
        } else {
            run("ip", &["address", "flush", "dev", "client"]);
        }
        let kea = asked_of_kea(&wire, &kea_asked, step.unicast, 0x0fe0_0000 + transaction);
        let (answered, later) = asked_of_the_server(&mut server, now, &our_asked);
        now = later;
        theirs.take(&kea);
        ours.take(&answered);
        met.extend(
            differences(&kea, &answered)
                .into_iter()
                .map(|difference| (step.name, difference)),
        );
    }
    let listed = departures();
    let (unlisted, unmet) = judged(&met, &listed);
    assert!(
        unlisted.is_empty() && unmet.is_empty(),
        "differences no clause lists: {unlisted:#?}\nlisted, not met: {unmet:#?}\nKea said:\n{}",
        kea_said()
    );
    kea_process
        .kill()
        .expect("Kea stopped, its namespace with it");
    let _ = kea_process.wait();
}

/// Verifies: REQ-DHCP-9. Technique: partition. Oracle: specification (the
/// differential's own reading: an answer of another kind is a difference
/// no clause lists).
#[test]
fn the_differential_finds_an_answer_of_another_kind_no_clause_lists() {
    let asked = client_message(CARD, Kind::Discover, &[]);
    let answered = |kind| {
        let mut answer = Message::new(kind, 0, CARD);
        answer.your_address = Ipv4Addr::new(192, 0, 2, 100);
        Answered::of(answer, (CARD, Ipv4Addr::new(192, 0, 2, 100)), &asked)
    };
    let (offer, ack) = (answered(Kind::Offer), answered(Kind::Ack));
    assert_eq!(differences(&offer, &offer), Vec::<Difference>::new());
    let swapped = differences(&offer, &ack);
    assert_eq!(
        swapped,
        [Difference::Kind {
            kea: Some(Kind::Offer),
            ours: Some(Kind::Ack),
        }]
    );
    let met: Vec<(&str, Difference)> = swapped
        .into_iter()
        .map(|difference| ("DISCOVER", difference))
        .collect();
    let (unlisted, unmet) = judged(&met, &departures());
    assert_eq!(unlisted, met);
    assert_eq!(unmet.len(), departures().len());
    // Silence against an answer, where, and which options, each too.
    assert_eq!(
        differences(&Answered::Nothing, &offer),
        [Difference::Kind {
            kea: None,
            ours: Some(Kind::Offer),
        }]
    );
    let Answered::Sent { message, .. } = &offer else {
        panic!("an offer");
    };
    let broadcast = Answered::of(
        message.clone(),
        (HardwareAddress::BROADCAST, Ipv4Addr::BROADCAST),
        &asked,
    );
    assert_eq!(
        differences(&offer, &broadcast),
        [Difference::To {
            kea: To::Given,
            ours: To::Broadcast,
        }]
    );
    let mut more = message.clone();
    more.options.insert(option::MESSAGE, b"said".to_vec());
    let more = Answered::of(more, (CARD, Ipv4Addr::new(192, 0, 2, 100)), &asked);
    assert_eq!(
        differences(&offer, &more),
        [Difference::Options {
            kea: Vec::new(),
            ours: vec![option::MESSAGE],
        }]
    );
    let Answered::Sent { message: said, .. } = &more else {
        panic!("an offer");
    };
    let mut other = said.clone();
    other.options.insert(option::MESSAGE, b"told".to_vec());
    assert_eq!(
        differences(
            &more,
            &Answered::of(other, (CARD, Ipv4Addr::new(192, 0, 2, 100)), &asked)
        ),
        [Difference::Values(vec![option::MESSAGE])]
    );
}
