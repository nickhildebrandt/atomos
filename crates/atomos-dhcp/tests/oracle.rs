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

use std::collections::VecDeque;
use std::io::{ErrorKind, Read as _};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::{Arc, LazyLock, mpsc};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dhcp::Randomness;
use atomos_dhcp::acd::Authority;
use atomos_dhcp::client::{Client, Configuration, Destination, Input, Loss, Output, Probe};
use atomos_dhcp::datagram::{self, Checksum};
use atomos_dhcp::lease::{Lease, Link, Route};
use atomos_dhcp::message::{self, CLIENT_PORT, HardwareAddress, Kind, Message, SERVER_PORT};
use atomos_dhcp::option;
use atomos_dhcp::privacy::{Identity, Proof, Standing};
use atomos_publicsuffix::SuffixList;
use atomos_syscall::net::{self, AddressFamily, SocketType, eth, sockopt};
<<<<<<< 0f483eae02
use atomos_testkit::followed::Followed;
||||||| 9cf6fc58702b
=======
use atomos_syscall_process::thread::UnshareFlags;
>>>>>>> caa90019f4
use atomos_testkit::timeout::Timeout;

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_DHCP_ORACLE_INSIDE";

/// The client's card, as the test sets it.
const CARD: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

/// Kea's address, on its own card.
const SERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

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
struct Urandom(std::fs::File);

impl Randomness for Urandom {
    fn fill(&mut self, bytes: &mut [u8]) {
        self.0.read_exact(bytes).expect("the kernel's randomness");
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

/// The datagram `frame` carries from `from` to `to`, where it is an IPv4
/// frame of UDP between those ports.
fn carried(frame: &[u8], from: u16, to: u16) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
    if frame.get(12..ETHERNET)? != IPV4 {
        return None;
    }
    // Kea's and busybox's checksums are their own, computed whole.
    let datagram = datagram::read(frame.get(ETHERNET..)?, Checksum::Ready).ok()?;
    (datagram.source.port() == from && datagram.destination.port() == to).then(|| {
        (
            datagram.source,
            datagram.destination,
            datagram.payload.to_vec(),
        )
    })
}

/// The next frame `socket` hears before `until`, carrying a datagram from
/// port `from` to port `to`.
fn heard(
    socket: &UdpSocket,
    (from, to): (u16, u16),
    until: Instant,
) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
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
    random: Urandom,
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
            random: Urandom(std::fs::File::open("/dev/urandom").expect("the kernel's randomness")),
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
            if let Some((_, _, payload)) =
                heard(&self.wire.hearing, (SERVER_PORT, CLIENT_PORT), woken)
            {
                let message = message::read(&payload).expect("Kea's message read");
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

/// Kea started in a network namespace of its own on the card `server`, the
/// other end of the card `client` in the test's, which carries the card's
<<<<<<< 0f483eae02
/// address the tests use. Kea, to be killed, and the namespace's holder,
/// given up as it is dropped.
fn kea() -> (Child, Followed) {
    // The holder says its ID once it is inside the namespace it made: the
    // line is the namespace's making.
    let mut holder = Followed::started("Kea's namespace's holder", {
        let mut holder = atomos_testkit::run::command("unshare");
        holder.args(["--net", "sh", "-c", "echo \"$$\"; exec sleep 600"]);
        holder
    });
    let pid = holder.line(
        "its ID, inside its namespace",
        Timeout::Answer.duration(),
        |line| line.parse::<u32>().is_ok(),
    );
||||||| 9cf6fc58702b
/// address the tests use. Kea and the namespace's holder, to be killed.
fn kea() -> (Child, Child) {
    let holder = atomos_testkit::run::command("unshare")
        .args(["--net", "sleep", "600"])
        .spawn()
        .expect("a network namespace for Kea");
    let pid = holder.id().to_string();
    let ours = std::fs::read_link("/proc/self/ns/net").expect("the test's namespace");
    let until = Instant::now() + Timeout::Answer.duration();
    while std::fs::read_link(format!("/proc/{pid}/ns/net"))
        .ok()
        .as_ref()
        == Some(&ours)
    {
        assert!(Instant::now() < until, "unshare made no namespace");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): the network namespace unshare makes, looked for \
                      in /proc every 10 ms; the event it should wait on instead: a line the \
                      namespace's holder prints once inside it, read from its pipe"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
=======
/// address the tests use. The namespace is a thread's own, which starts
/// Kea in it: a program a thread starts is in the thread's network
/// namespace, and holds it for as long as it runs.
///
/// Each end transmits before anything is sent out of it
/// (`atomos_testkit::card::transmitting`): `client`, brought up first, is
/// the end whose queue the kernel's link watch gives, a moment after it
/// says `IFF_RUNNING`, and the client's first discovery goes out of it;
/// `server`, brought up second, has its queue at once, and its state up is
/// what Kea opens its sockets on -- a card not running at Kea's start is one
/// Kea never serves.
fn kea() -> Child {
>>>>>>> caa90019f4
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
        std::fs::write("/run/kea-dhcp4.conf", KEA).expect("Kea's configuration written");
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
<<<<<<< 0f483eae02
    for command in [
        "ip link set lo up",
        "ip address add 192.0.2.1/24 dev server",
        "ip link set server up",
    ] {
        let mut arguments = vec!["-t", pid.as_str(), "-n"];
        arguments.extend(command.split(' '));
        run("nsenter", &arguments);
    }
    // Kea opens no socket on a card not yet running, which the kernel says
    // of a pair of virtual cards a moment after both are up.
    let until = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = atomos_testkit::run::command("nsenter")
            .args(["-t", &pid, "-n", "ip", "-o", "link", "show", "server"])
            .output()
            .expect("ip runs");
        if String::from_utf8_lossy(&said.stdout).contains("state UP") {
            break;
        }
        assert!(Instant::now() < until, "Kea's card never ran");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): Kea's card running, asked of ip every 10 ms; the \
                    event it should wait on instead: the kernel's announcement of the link \
                    running (rtnetlink RTM_NEWLINK with IFF_RUNNING), watched by one `ip monitor \
                    link` in the namespace"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::write("/run/kea-dhcp4.conf", KEA).expect("Kea's configuration written");
    let server = atomos_testkit::run::command("nsenter")
        .args(["-t", &pid, "-n", "kea-dhcp4", "-c", "/run/kea-dhcp4.conf"])
        .env("KEA_LOCKFILE_DIR", "none")
        .env("KEA_PIDFILE_DIR", "/run")
        .stdout(Stdio::from(
            std::fs::File::create("/run/kea.out").expect("Kea's output"),
        ))
        .stderr(Stdio::from(
            std::fs::File::create("/run/kea.err").expect("Kea's errors"),
        ))
        .spawn()
        .expect("Kea started");
||||||| 9cf6fc58702b
    for command in [
        "ip link set lo up",
        "ip address add 192.0.2.1/24 dev server",
        "ip link set server up",
    ] {
        let mut arguments = vec!["-t", pid.as_str(), "-n"];
        arguments.extend(command.split(' '));
        run("nsenter", &arguments);
    }
    // Kea opens no socket on a card not yet running, which the kernel says
    // of a pair of virtual cards a moment after both are up.
    let until = Instant::now() + Timeout::Answer.duration();
    loop {
        let said = atomos_testkit::run::command("nsenter")
            .args(["-t", &pid, "-n", "ip", "-o", "link", "show", "server"])
            .output()
            .expect("ip runs");
        if String::from_utf8_lossy(&said.stdout).contains("state UP") {
            break;
        }
        assert!(Instant::now() < until, "Kea's card never ran");
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/pauses.tsv): Kea's card running, asked of ip every 10 ms; the \
                      event it should wait on instead: the kernel's announcement of the link \
                      running (rtnetlink RTM_NEWLINK with IFF_RUNNING), watched by one `ip monitor \
                      link` in the namespace"
        )]
        std::thread::sleep(Duration::from_millis(10));
    }
    std::fs::write("/run/kea-dhcp4.conf", KEA).expect("Kea's configuration written");
    let server = atomos_testkit::run::command("nsenter")
        .args(["-t", &pid, "-n", "kea-dhcp4", "-c", "/run/kea-dhcp4.conf"])
        .env("KEA_LOCKFILE_DIR", "none")
        .env("KEA_PIDFILE_DIR", "/run")
        .stdout(Stdio::from(
            std::fs::File::create("/run/kea.out").expect("Kea's output"),
        ))
        .stderr(Stdio::from(
            std::fs::File::create("/run/kea.err").expect("Kea's errors"),
        ))
        .spawn()
        .expect("Kea started");
=======
    wired.send(()).expect("Kea's thread waits");
    atomos_testkit::card::transmitting("client").unwrap_or_else(|error| {
        panic!("the client's card: {}", atomos_error::said(&error));
    });
    let server = serving.join().expect("Kea started in its namespace");
>>>>>>> caa90019f4
    // Listening once it says it started, its sockets open before.
<<<<<<< 0f483eae02
    kea_says("DHCP4_STARTED ", &server, Timeout::Start);
    (server, holder)
||||||| 9cf6fc58702b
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
    (server, holder)
=======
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
>>>>>>> caa90019f4
}

/// Until Kea, `server`, has said a line holding `word` in its log, within
/// `within`: looked for at once, and again each time Kea writes to its log
/// (inotify's `IN_MODIFY`) or ends -- its word as it says it.
fn kea_says(word: &str, server: &Child, within: Timeout) {
    let mut growth =
        atomos_testkit::watched::Growth::watched(Path::new("/run/kea.out"), Some(server.id()));
    let deadline = Instant::now() + within.duration();
    while !kea_said().contains(word) {
        assert!(
            growth.awaited(deadline),
            "Kea has not said {word} within {:?}:\n{}",
            within.duration(),
            kea_said()
        );
    }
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
<<<<<<< 0f483eae02
    let (mut server, holder) = kea();
||||||| 9cf6fc58702b
    let (mut server, mut holder) = kea();
=======
    let mut server = kea();
>>>>>>> caa90019f4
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
    kea_says("DHCP4_RELEASE ", &server, Timeout::Answer);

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
<<<<<<< 0f483eae02
    server.kill().expect("Kea stopped");
    let _ = atomos_testkit::run::reaped(&mut server, atomos_testkit::timeout::Timeout::Answer);
    drop(holder);
||||||| 9cf6fc58702b
    server.kill().expect("Kea stopped");
    holder.kill().expect("Kea's namespace given up");
    let _ = server.wait();
    let _ = holder.wait();
=======
    server.kill().expect("Kea stopped, its namespace with it");
    let _ = server.wait();
>>>>>>> caa90019f4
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
    atomos_testkit::run::stopped(&mut client);
    let (source, destination, payload) = found.expect("busybox's discovery heard");
    assert_eq!(
        source,
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, CLIENT_PORT)
    );
    assert_eq!(
        destination,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, SERVER_PORT)
    );
    let discovery = message::read(&payload).expect("busybox's discovery read");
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
<<<<<<< 0f483eae02
    let (mut server, holder) = kea();
||||||| 9cf6fc58702b
    let (mut server, mut holder) = kea();
=======
    let mut server = kea();
>>>>>>> caa90019f4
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
    for (what, mut times) in [
        ("atomos-dhcp, discovered", discovered),
        ("atomos-dhcp, from its discovery sent", exchanged),
        ("atomos-dhcp, INIT-REBOOT", rebooted),
        ("busybox udhcpc, discovered and released", busybox),
    ] {
        times.sort_unstable();
        println!(
            "{what}: median {:.1} ms, fastest {:.1} ms, slowest {:.1} ms over {}",
            times[times.len() / 2].as_secs_f64() * 1_000.0,
            times[0].as_secs_f64() * 1_000.0,
            times[times.len() - 1].as_secs_f64() * 1_000.0,
            times.len()
        );
    }
<<<<<<< 0f483eae02
    server.kill().expect("Kea stopped");
    let _ = atomos_testkit::run::reaped(&mut server, atomos_testkit::timeout::Timeout::Answer);
    drop(holder);
||||||| 9cf6fc58702b
    server.kill().expect("Kea stopped");
    holder.kill().expect("Kea's namespace given up");
    let _ = server.wait();
    let _ = holder.wait();
=======
    server.kill().expect("Kea stopped, its namespace with it");
    let _ = server.wait();
>>>>>>> caa90019f4
}
