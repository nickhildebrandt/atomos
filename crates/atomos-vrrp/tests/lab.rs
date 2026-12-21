// SPDX-License-Identifier: Apache-2.0

//! The router on the wire: two members of a pair, each in a network
//! namespace of its own, on a shared link -- a bridge a stranger is on as
//! well -- and on a link of their own, each member's router run over raw
//! sockets of VRRP's protocol as an engine runs it. The virtual router's
//! macvlan link of its virtual MAC address, up with the virtual address on
//! it while the member is active, is what the reconciler makes (decision
//! 0151): the advertisements on the shared link leave through it, from the
//! virtual MAC address as RFC 9568 section 7.2 has it. Each test runs
//! itself again in a user, mount and network namespace of its own, where it
//! is root; each member, and the stranger, is the test's binary run again
//! in its namespace by `ip netns exec`.
//!
//! The breakers of roadmap M21.11, each shown to hold and, where a way of
//! Q-378's is what holds it, shown to fail without that way:
//!
//! - **a stranger on the shared link** -- advertisements from its own
//!   address, and forged from each member's -- moves neither member; the
//!   same forgery with the link of their own cut moves the backup, which
//!   is the second way's work;
//! - **the link of their own lost** splits no brain, nor does the shared
//!   link lost for the backup alone; a true split -- both ways -- makes both
//!   active, and the shared link mended makes one again, once the higher
//!   priority has been heard on it over three intervals;
//! - **a priority of nought** hands the address over within the skew, the
//!   advertisements from the virtual MAC address before and after it, and
//!   the bridge learns the new member's port from them; a returning primary
//!   takes it back by preemption once its preemption delay is over, and a
//!   member killed without a word is followed after the down interval.
//!
//! And keepalived, Debian's, as the peer of another implementation
//! (decision 0151; measurement 0139): a measurement run by hand, A-3's
//! one-off exploration.
//!
//! What a member does that no engine does yet is said, not done: the
//! gratuitous ARP of an announcement needs a packet socket's address
//! (roadmap M21.7), and the test's own sockets are the standard library's.

mod common;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::os::fd::OwnedFd;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_testkit::timeout::Timeout;
use atomos_vrrp::advertisement::{GROUP, Interval};
use atomos_vrrp::router::{self, Configuration, Input, Output, PREEMPTION_DELAY, Router, State};
use atomos_vrrp::{arp, packet};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use common::{
    ID, LAN_A, LAN_B, Member, PAIR_A, PAIR_B, PRIORITY_A, PRIORITY_B, STRANGER, VIRTUAL,
    advertisement, pair,
};

/// Set where a test runs inside its namespaces.
const INSIDE: &str = "ATOMOS_VRRP_LAB_INSIDE";

/// Set where the test's binary runs as a member: `a` or `b`, and whether
/// the link of their own is a way, `a:pair` or `a:shared`.
const MEMBER: &str = "ATOMOS_VRRP_LAB_MEMBER";

/// Set where it runs as the stranger: what it sends, as
/// `<source>/<priority>` joined by commas.
const STRANGER_SENDS: &str = "ATOMOS_VRRP_LAB_STRANGER";

/// Where Debian's keepalived is unpacked, for the measurement.
const KEEPALIVED: &str = "ATOMOS_VRRP_KEEPALIVED";

/// The links' names in a member's namespace, by their place.
const LINKS: [&str; 2] = ["lan", "pair"];

/// What a member's line begins with, among the test harness's own.
const SAID: &str = "vrrp: ";

/// How often a member looks at its links' carrier: what an engine hears
/// from the kernel's announcements at once.
const CARRIER: Duration = Duration::from_millis(50);

/// How long a window is watched for a member that must not move: longer
/// than any down interval of the pair twice.
const WINDOW: Duration = Duration::from_secs(8);

/// How long the stranger sends for: longer than a down interval.
const FORGING: Duration = Duration::from_secs(5);

/// How long tshark captures the shared link for: three advertisements.
const CAPTURE: Duration = Duration::from_secs(3);

/// The virtual router's macvlan link in a member's namespace.
const MACVLAN: &str = "vrrp10";

/// The virtual router's MAC address, as `ip`, tshark and `bridge` write it.
fn virtual_mac() -> String {
    let digits = hex::encode(arp::virtual_mac(ID));
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| String::from_utf8_lossy(pair))
        .collect::<Vec<_>>()
        .join(":")
}

/// Runs `scenario` as root of a user, mount and network namespace of its
/// own: the test `name` runs itself again there. Run as a member or the
/// stranger, it is that instead.
fn lab(name: &str, scenario: fn(&mut Lab)) {
    if let Ok(description) = std::env::var(MEMBER) {
        member(&description);
        return;
    }
    if let Ok(description) = std::env::var(STRANGER_SENDS) {
        stranger(&description);
        return;
    }
    if std::env::var_os(INSIDE).is_some() {
        let mut lab = Lab::new(name);
        scenario(&mut lab);
        lab.end();
        return;
    }
    let out = Command::new("timeout")
        .arg(Timeout::Scenario.duration().as_secs().to_string())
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
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin; set -e; mount -t tmpfs tmpfs /run; \
             exec \"$0\" --exact {name} --ignored --nocapture --test-threads=1"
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
    // What the lab measured, for --nocapture to show.
    print!("{said}");
}

/// `program` with `arguments`, which has to succeed.
fn run(program: &str, arguments: &[&str]) {
    let out = Command::new(program)
        .args(arguments)
        .output()
        .unwrap_or_else(|error| panic!("{program} runs: {}", atomos_journal::said(&error)));
    assert!(
        out.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// What `ip` says of the namespace `namespace`'s IPv4 addresses.
fn addresses(namespace: &str) -> String {
    let out = Command::new("ip")
        .args(["-n", namespace, "-br", "-4", "address", "show"])
        .output()
        .unwrap_or_else(|error| panic!("ip runs: {}", atomos_journal::said(&error)));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A member's or the lab's name.
fn named(member: Member) -> &'static str {
    match member {
        Member::A => "a",
        Member::B => "b",
    }
}

/// A line a member said, with when the lab heard it.
#[derive(Debug, Clone)]
struct Line {
    member: Member,
    at: Instant,
    text: String,
}

/// The lab: its namespaces, its members running, and what they said.
struct Lab {
    name: String,
    lines: Receiver<Line>,
    sender: Sender<Line>,
    running: Vec<(Member, Child, Option<ChildStdin>)>,
    heard: Vec<Line>,
}

impl Lab {
    /// The namespaces `a`, `b` and the stranger's `s`, on a bridge `lan`;
    /// `a` and `b` on a link of their own, `pair`.
    fn new(name: &str) -> Self {
        for namespace in ["a", "b", "s"] {
            run("ip", &["netns", "add", namespace]);
            run("ip", &["-n", namespace, "link", "set", "lo", "up"]);
        }
        run("ip", &["link", "add", "lan", "type", "bridge"]);
        run("ip", &["link", "set", "lan", "up"]);
        for (namespace, address) in [("a", LAN_A), ("b", LAN_B), ("s", STRANGER)] {
            let port = format!("lan-{namespace}");
            run(
                "ip",
                &[
                    "link", "add", &port, "type", "veth", "peer", "name", "lan", "netns", namespace,
                ],
            );
            run("ip", &["link", "set", &port, "master", "lan", "up"]);
            run("ip", &["-n", namespace, "link", "set", "lan", "up"]);
            run(
                "ip",
                &[
                    "-n",
                    namespace,
                    "address",
                    "add",
                    &format!("{address}/24"),
                    "dev",
                    "lan",
                ],
            );
        }
        run(
            "ip",
            &[
                "-n", "a", "link", "add", "pair", "type", "veth", "peer", "name", "pair", "netns",
                "b",
            ],
        );
        // Each member's macvlan link of the virtual MAC address, down
        // until the member is active.
        for namespace in ["a", "b"] {
            run(
                "ip",
                &[
                    "-n",
                    namespace,
                    "link",
                    "add",
                    MACVLAN,
                    "link",
                    "lan",
                    "address",
                    &virtual_mac(),
                    "type",
                    "macvlan",
                    "mode",
                    "bridge",
                ],
            );
        }
        for (namespace, address) in [("a", PAIR_A), ("b", PAIR_B)] {
            run("ip", &["-n", namespace, "link", "set", "pair", "up"]);
            run(
                "ip",
                &[
                    "-n",
                    namespace,
                    "address",
                    "add",
                    &format!("{address}/30"),
                    "dev",
                    "pair",
                ],
            );
        }
        let (sender, lines) = mpsc::channel();
        Self {
            name: name.to_owned(),
            lines,
            sender,
            running: Vec::new(),
            heard: Vec::new(),
        }
    }

    /// The test's binary run again as `member`, in its namespace, the link
    /// of their own a way where `dedicated` says so.
    fn start(&mut self, member: Member, dedicated: bool) {
        let description = format!(
            "{}:{}",
            named(member),
            if dedicated { "pair" } else { "shared" }
        );
        let mut child = Command::new("ip")
            .args(["netns", "exec", named(member)])
            .arg(std::env::current_exe().expect("the test's own binary"))
            .args([
                "--exact",
                &self.name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(MEMBER, description)
            .env_remove(INSIDE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("a member starts: {}", atomos_journal::said(&error)));
        let stdout = child.stdout.take().expect("a pipe");
        let stdin = child.stdin.take();
        let sender = self.sender.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                // The harness writes a test's name without ending its
                // line: the member's first line follows it.
                if let Some(text) = line.split_once(SAID).map(|(_, text)| text) {
                    let line = Line {
                        member,
                        at: Instant::now(),
                        text: text.to_owned(),
                    };
                    println!("{} {}", named(member), line.text);
                    if sender.send(line).is_err() {
                        return;
                    }
                }
            }
        });
        self.running.push((member, child, stdin));
    }

    /// `member` stopped as a machine stops it: told to leave, and gone.
    fn stop(&mut self, member: Member) {
        let place = self.place(member);
        let (_, mut child, stdin) = self.running.remove(place);
        drop(stdin);
        let status = child.wait().expect("the member ends");
        assert!(status.success(), "{} ended {status}", named(member));
    }

    /// `member` killed without a word.
    fn kill(&mut self, member: Member) {
        let place = self.place(member);
        let (_, mut child, _) = self.running.remove(place);
        child.kill().expect("the member is killed");
        let _ = child.wait();
    }

    fn place(&self, member: Member) -> usize {
        self.running
            .iter()
            .position(|(running, ..)| *running == member)
            .unwrap_or_else(|| panic!("{} runs", named(member)))
    }

    /// When `member` says `text`, waiting for it at most the strictest
    /// timeout.
    fn said(&mut self, member: Member, text: &str) -> Instant {
        if let Some(line) = self
            .heard
            .iter()
            .find(|line| line.member == member && line.text == text)
        {
            return line.at;
        }
        let until = Instant::now() + Timeout::Answer.duration();
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    let found = line.member == member && line.text == text;
                    let at = line.at;
                    self.heard.push(line);
                    if found {
                        return at;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!("{} never said {text:?}: {:#?}", named(member), self.heard)
                }
            }
        }
    }

    /// What the members say within `window` from now.
    fn within(&mut self, window: Duration) -> Vec<Line> {
        let until = Instant::now() + window;
        let mut said = Vec::new();
        while let Ok(line) = self
            .lines
            .recv_timeout(until.saturating_duration_since(Instant::now()))
        {
            self.heard.push(line.clone());
            said.push(line);
        }
        said
    }

    /// Forgets what was said so far, so that the next [`Lab::said`] waits
    /// for a line said from now on.
    fn forget(&mut self) {
        self.heard.clear();
        while let Ok(line) = self.lines.try_recv() {
            drop(line);
        }
    }

    /// The stranger sends each of `sends` -- a source address and a
    /// priority -- after each advertisement of a's, for [`FORGING`].
    fn stranger(&self, sends: &[(Ipv4Addr, u8)]) {
        let description: Vec<String> = sends
            .iter()
            .map(|(source, priority)| format!("{source}/{priority}"))
            .collect();
        let out = Command::new("ip")
            .args(["netns", "exec", "s"])
            .arg(std::env::current_exe().expect("the test's own binary"))
            .args([
                "--exact",
                &self.name,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(STRANGER_SENDS, description.join(","))
            .env_remove(INSIDE)
            .output()
            .unwrap_or_else(|error| panic!("the stranger runs: {}", atomos_journal::said(&error)));
        assert!(
            out.status.success(),
            "the stranger: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Every member still running stopped.
    fn end(mut self) {
        while let Some((member, ..)) = self.running.first() {
            let member = *member;
            self.stop(member);
        }
    }
}

/// What a member's raw socket of VRRP's protocol is: bound to `device`,
/// the time to live 255 on what it sends to the group, never its own sent
/// back.
fn raw(device: &str) -> Socket {
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(112)))
        .expect("a raw socket, as root of the namespace");
    socket
        .bind_device(Some(device.as_bytes()))
        .expect("bound to its link");
    socket
        .set_multicast_ttl_v4(255)
        .expect("a time to live of 255");
    socket
        .set_multicast_loop_v4(false)
        .expect("its own not heard");
    socket
}

/// What a member's loop is told.
enum Arrival {
    /// A link heard a packet.
    Packet(usize, Vec<u8>),
    /// The lab closed its standard input: leave.
    Leave,
}

/// What a member's router asks, carried out as an engine and the
/// reconciler would: its sockets, one sending from each link, and whether
/// it holds the virtual address.
struct Hands {
    configuration: Configuration,
    sending: Vec<Socket>,
    holds: bool,
}

impl Hands {
    /// `outputs` carried out.
    fn act(&mut self, outputs: Vec<Output>) {
        for output in outputs {
            match output {
                Output::Advertise {
                    link,
                    advertisement,
                } => {
                    let own = self.configuration.links[link].own;
                    self.sending[link]
                        .send_to(
                            &advertisement.bytes(own, GROUP),
                            &SockAddr::from(SocketAddrV4::new(GROUP, 0)),
                        )
                        .expect("the advertisement is sent");
                }
                Output::Became(state) => {
                    // The virtual address on the macvlan link of the
                    // virtual MAC address, up while the member is active.
                    let virtual_address = format!("{VIRTUAL}/24");
                    if state == State::Active {
                        run("ip", &["address", "add", &virtual_address, "dev", MACVLAN]);
                        run("ip", &["link", "set", MACVLAN, "up"]);
                        self.holds = true;
                    } else if self.holds {
                        run("ip", &["link", "set", MACVLAN, "down"]);
                        run("ip", &["address", "del", &virtual_address, "dev", MACVLAN]);
                        self.holds = false;
                    }
                    say(&format!("became {}", state.word()));
                }
                Output::Announce { group } => {
                    say(&format!(
                        "announced {}",
                        self.configuration.groups[group].id
                    ));
                }
                Output::Discarded {
                    link,
                    source,
                    reason,
                } => say(&format!(
                    "discarded {source} on {}: {}",
                    LINKS[link],
                    reason.said()
                )),
            }
        }
    }
}

/// Each link of `configuration` heard, what it hears handed to `sender`;
/// the sockets that send on each, by the link's place: through the virtual
/// router's macvlan link on the group's link, and on the link of their
/// own through that link.
fn links(configuration: &Configuration, sender: &Sender<Arrival>) -> Vec<Socket> {
    let mut sending = Vec::new();
    for (place, link) in configuration.links.iter().enumerate() {
        // One socket hears the group, unbound: a raw socket bound to an
        // address hears only what is sent to it (raw(7)).
        let hearing = raw(LINKS[place]);
        hearing
            .join_multicast_v4(&GROUP, &link.own)
            .expect("joined to VRRP's group");
        let carries_a_group = configuration.groups.iter().any(|group| group.link == place);
        let sends = raw(if carries_a_group {
            MACVLAN
        } else {
            LINKS[place]
        });
        sends
            .bind(&SockAddr::from(SocketAddrV4::new(link.own, 0)))
            .expect("sends from the member's own address");
        sending.push(sends);
        let sender = sender.clone();
        std::thread::spawn(move || {
            let mut bytes = [0u8; 2_048];
            loop {
                let length = (&hearing).read(&mut bytes).expect("the link is heard");
                if sender
                    .send(Arrival::Packet(place, bytes[..length].to_vec()))
                    .is_err()
                {
                    return;
                }
            }
        });
    }
    sending
}

/// The test's binary as a member: `description` says which, and its ways.
fn member(description: &str) {
    let (name, ways) = description.split_once(':').expect("<member>:<ways>");
    let which = if name == "a" { Member::A } else { Member::B };
    let configuration = pair(which, ways == "pair");
    let mut router = Router::new(configuration.clone()).expect("the lab's configuration runs");
    let (sender, events) = mpsc::channel();
    let mut hands = Hands {
        sending: links(&configuration, &sender),
        configuration,
        holds: false,
    };
    std::thread::spawn(move || {
        let mut rest = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut rest);
        let _ = sender.send(Arrival::Leave);
    });
    let started = Instant::now();
    let mut carrier = vec![true; hands.configuration.links.len()];
    hands.act(router.step(Input::Start, started.elapsed()));
    loop {
        for (place, was) in carrier.iter_mut().enumerate() {
            let up = std::fs::read_to_string(format!("/sys/class/net/{}/carrier", LINKS[place]))
                .is_ok_and(|said| said.trim() == "1");
            if up != *was {
                *was = up;
                say(&format!(
                    "carrier {} {}",
                    LINKS[place],
                    if up { "up" } else { "down" }
                ));
                hands.act(router.step(Input::Carrier { link: place, up }, started.elapsed()));
            }
        }
        if router
            .deadline()
            .is_some_and(|deadline| deadline <= started.elapsed())
        {
            hands.act(router.step(Input::Woken, started.elapsed()));
        }
        let wait = router.deadline().map_or(CARRIER, |deadline| {
            deadline.saturating_sub(started.elapsed()).min(CARRIER)
        });
        match events.recv_timeout(wait) {
            Ok(Arrival::Packet(link, bytes)) => match packet::read(&bytes) {
                Ok(heard) => {
                    if heard.advertisement.priority == 0 {
                        say(&format!("heard {} leave on {}", heard.source, LINKS[link]));
                    }
                    hands.act(router.step(Input::Heard { link, heard }, started.elapsed()));
                }
                Err(error) => say(&format!(
                    "refused on {}: {}",
                    LINKS[link],
                    atomos_journal::said(&error)
                )),
            },
            Ok(Arrival::Leave) => {
                hands.act(router.step(Input::Stop, started.elapsed()));
                say("left");
                return;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => panic!("the member's events ended"),
        }
    }
}

/// A member's line, for the lab to hear.
fn say(text: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{SAID}{text}").expect("the lab hears");
    out.flush().expect("the lab hears");
}

/// The test's binary as the stranger: each of `description`'s advertisements sent
/// as a whole packet, its source written by the stranger, at once after
/// each advertisement a's own address sends on the shared link, for
/// [`FORGING`] -- so that a forged leaving falls where a backup's wait for
/// a's next one is longest.
fn stranger(description: &str) {
    let sends: Vec<(Ipv4Addr, u8)> = description
        .split(',')
        .map(|send| {
            let (source, priority) = send.split_once('/').expect("<source>/<priority>");
            (
                source.parse().expect("an address"),
                priority.parse().expect("a priority"),
            )
        })
        .collect();
    let socket = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::from(112)))
        .expect("a raw socket, as root of the namespace");
    socket
        .set_header_included_v4(true)
        .expect("the stranger writes the header");
    socket
        .bind_device(Some(b"lan"))
        .expect("bound to the shared link");
    socket
        .set_multicast_if_v4(&STRANGER)
        .expect("sends from the shared link");
    socket
        .join_multicast_v4(&GROUP, &STRANGER)
        .expect("joined to VRRP's group");
    // Its own forgeries, a's address on them, never heard back as a's.
    socket
        .set_multicast_loop_v4(false)
        .expect("its own not heard");
    // Held as the standard library's datagram socket -- recv(2) and
    // SO_RCVTIMEO are the same calls on either -- so that `Uninterrupted`
    // reads it (§5d rule 38).
    let hearing = UdpSocket::from(OwnedFd::from(
        socket.try_clone().expect("a second descriptor"),
    ));
    let mut bounded = Uninterrupted::unbounded(&hearing);
    bounded.set_deadline(Some(Instant::now() + FORGING));
    let mut bytes = [0u8; 2_048];
    while let Ok(length) = bounded.received(|hearing| hearing.recv(&mut bytes)) {
        if packet::read(&bytes[..length])
            .is_ok_and(|heard| heard.source == LAN_A && heard.advertisement.priority == PRIORITY_A)
        {
            for (source, priority) in &sends {
                let packet = packet::bytes(*source, &advertisement(ID, *priority, &[VIRTUAL]));
                socket
                    .send_to(&packet, &SockAddr::from(SocketAddrV4::new(GROUP, 0)))
                    .expect("the forgery is sent");
            }
        }
    }
}

/// The lab with both members running, the link of their own a way, and
/// settled: a active, b its backup.
fn settled(lab: &mut Lab) {
    lab.start(Member::A, true);
    lab.start(Member::B, true);
    lab.said(Member::A, "became active");
    lab.said(Member::B, "became backup");
    assert!(
        addresses("a").contains(&format!("{VIRTUAL}/24")),
        "{}",
        addresses("a")
    );
    assert!(
        !addresses("b").contains(&format!("{VIRTUAL}/24")),
        "{}",
        addresses("b")
    );
}

/// The VRRP frames tshark captures on the shared link's bridge for
/// [`CAPTURE`]: each one's source MAC address and source address.
fn captured() -> Vec<(String, Ipv4Addr)> {
    let out = Command::new("timeout")
        .arg(Timeout::Answer.duration().as_secs().to_string())
        .args(["tshark", "-n", "-i", "lan", "-a"])
        .arg(format!("duration:{}", CAPTURE.as_secs()))
        .args([
            "-f",
            "ip proto 112",
            "-T",
            "fields",
            "-e",
            "eth.src",
            "-e",
            "ip.src",
        ])
        .output()
        .unwrap_or_else(|error| panic!("tshark runs: {}", atomos_journal::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "tshark: {}{said}",
        String::from_utf8_lossy(&out.stderr)
    );
    said.lines()
        .filter_map(|line| {
            let (mac, source) = line.split_once('\t')?;
            Some((mac.to_owned(), source.parse().ok()?))
        })
        .collect()
}

/// That what tshark captures from `source` on the shared link is three
/// advertisements or so, each from the virtual MAC address.
fn advertises_from_the_virtual_mac(source: Ipv4Addr) {
    let frames = captured();
    let from: Vec<&String> = frames
        .iter()
        .filter(|(_, sent)| *sent == source)
        .map(|(mac, _)| mac)
        .collect();
    assert!(from.len() >= 2, "{frames:?}");
    assert!(from.iter().all(|mac| **mac == virtual_mac()), "{frames:?}");
}

/// The bridge's port the virtual MAC address is learnt on, as `bridge`
/// says it.
fn learnt_on() -> String {
    let out = Command::new("bridge")
        .args(["fdb", "show", "br", "lan"])
        .output()
        .unwrap_or_else(|error| panic!("bridge runs: {}", atomos_journal::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    said.lines()
        .find(|line| line.starts_with(&virtual_mac()))
        .and_then(|line| {
            line.split_whitespace()
                .skip_while(|word| *word != "dev")
                .nth(1)
        })
        .unwrap_or_else(|| panic!("the virtual MAC address is learnt: {said}"))
        .to_owned()
}

/// Whether any line of `lines` says a member changed its state.
fn moved(lines: &[Line]) -> bool {
    lines.iter().any(|line| line.text.starts_with("became"))
}

#[test]
#[ignore = "an oracle: needs unshare, ip, and the mechanism stage runs it"]
fn a_stranger_s_advertisements_on_the_shared_link_move_neither_member() {
    lab(
        "a_stranger_s_advertisements_on_the_shared_link_move_neither_member",
        |lab| {
            settled(lab);
            lab.forget();
            // From its own address, as the highest backup and as a leaving
            // active router; forged as a leaving a, and as b with a
            // priority b never has.
            lab.stranger(&[(STRANGER, 254), (STRANGER, 0), (LAN_A, 0), (LAN_B, 254)]);
            let said = lab.within(Duration::from_secs(1));
            assert!(!moved(&lab.heard), "{:#?}", lab.heard);
            assert!(!moved(&said), "{said:#?}");
            for member in [Member::A, Member::B] {
                lab.said(
                    member,
                    "discarded 192.0.2.66 on lan: sent from an address no member has on the link",
                );
            }
            lab.said(
                Member::A,
                "discarded 192.0.2.3 on lan: with the priority 254, which the member does not advertise",
            );
            // A packet from a member's own address never reaches it: the
            // kernel drops a source of its own as a martian.
            assert!(
                lab.heard
                    .iter()
                    .all(|line| !line.text.contains("own address")),
                "{:#?}",
                lab.heard
            );
            // b heard the forged leaving, and the link of their own, where
            // a was heard, held it.
            lab.said(Member::B, "heard 192.0.2.2 leave on lan");
            assert!(addresses("a").contains(&format!("{VIRTUAL}/24")));
            // The second way is what held b: without it, a forged leaving
            // moves it -- two active members until b has heard a's higher
            // priority on the shared link over three intervals, which
            // sends it back.
            run("ip", &["-n", "a", "link", "set", "pair", "down"]);
            lab.said(Member::B, "carrier pair down");
            lab.forget();
            lab.stranger(&[(LAN_A, 0)]);
            lab.said(Member::B, "became active");
            lab.said(Member::B, "became backup");
            assert!(
                lab.heard
                    .iter()
                    .all(|line| line.member != Member::A || !line.text.starts_with("became"))
            );
            assert!(addresses("a").contains(&format!("{VIRTUAL}/24")));
        },
    );
}

#[test]
#[ignore = "an oracle: needs unshare, ip, and the mechanism stage runs it"]
fn a_lost_way_splits_no_brain_and_a_true_split_heals_once_a_way_is_back() {
    lab(
        "a_lost_way_splits_no_brain_and_a_true_split_heals_once_a_way_is_back",
        |lab| {
            settled(lab);
            // The link of their own lost: b still hears a on the shared
            // link.
            run("ip", &["-n", "b", "link", "set", "pair", "down"]);
            let said = lab.within(WINDOW);
            assert!(!moved(&said), "{said:#?}");
            assert!(!addresses("b").contains(&format!("{VIRTUAL}/24")));
            run("ip", &["-n", "b", "link", "set", "pair", "up"]);
            lab.said(Member::B, "carrier pair up");
            // The shared link lost between them, its carrier kept: b
            // still hears a on the link of their own.
            run("ip", &["link", "set", "lan-b", "nomaster"]);
            let said = lab.within(WINDOW);
            assert!(!moved(&said), "{said:#?}");
            // Both ways: a split VRRP cannot tell from a dead partner.
            lab.forget();
            run("ip", &["-n", "b", "link", "set", "pair", "down"]);
            lab.said(Member::B, "became active");
            assert!(addresses("a").contains(&format!("{VIRTUAL}/24")));
            assert!(addresses("b").contains(&format!("{VIRTUAL}/24")));
            // The shared link mended, the link of their own without
            // carrier: the shared link decides, and b steps down once it
            // has heard a's higher priority there over three intervals --
            // shared evidence alone moves no active member at once.
            lab.forget();
            let mended = Instant::now();
            run("ip", &["link", "set", "lan-b", "master", "lan"]);
            let took = lab.said(Member::B, "became backup") - mended;
            let challenge = router::challenge(Interval::SECOND);
            println!(
                "stepped down for the shared link alone in {took:?} (the challenge is {challenge:?})"
            );
            assert!(took >= challenge, "{took:?}");
            // At the advertisement that completes the run, which a's
            // schedule puts up to an interval after the mending.
            let interval = Interval::SECOND.duration();
            assert!(
                took <= interval * router::CHALLENGE + interval + Duration::from_millis(300),
                "{took:?}"
            );
            assert!(!addresses("b").contains(&format!("{VIRTUAL}/24")));
            assert!(addresses("a").contains(&format!("{VIRTUAL}/24")));
        },
    );
}

#[test]
#[ignore = "an oracle: needs unshare, ip, and the mechanism stage runs it"]
fn a_leaving_member_hands_over_within_the_skew_and_a_dead_one_after_the_down_interval() {
    lab(
        "a_leaving_member_hands_over_within_the_skew_and_a_dead_one_after_the_down_interval",
        |lab| {
            settled(lab);
            // a advertises from the virtual MAC address, and the bridge
            // learns a's port for it.
            advertises_from_the_virtual_mac(LAN_A);
            assert_eq!(learnt_on(), "lan-a");
            lab.forget();
            let left = Instant::now();
            lab.stop(Member::A);
            let took = lab.said(Member::B, "became active") - left;
            let skew = router::skew(PRIORITY_B, Interval::SECOND);
            println!("handed over by a priority of nought in {took:?} (the skew is {skew:?})");
            // The skew, and what the lab's processes and pipes add to it.
            assert!(took >= skew, "{took:?}");
            assert!(took <= skew + Duration::from_millis(300), "{took:?}");
            assert!(addresses("b").contains(&format!("{VIRTUAL}/24")));
            assert!(!addresses("a").contains(&format!("{VIRTUAL}/24")));
            // b advertises from the same virtual MAC address, and the bridge
            // learns b's port for it from them.
            advertises_from_the_virtual_mac(LAN_B);
            assert_eq!(learnt_on(), "lan-b");
            // The primary back: it preempts once eligible for its delay, at
            // the next advertisement of b's after its skew, and b steps
            // down.
            lab.forget();
            let back = Instant::now();
            lab.start(Member::A, true);
            lab.said(Member::A, "became active");
            let took = lab.said(Member::B, "became backup") - back;
            let delay = Interval::SECOND.duration() * u32::from(PREEMPTION_DELAY);
            println!("taken back by preemption in {took:?} (the delay is {delay:?})");
            assert!(took >= delay, "{took:?}");
            assert!(
                took <= delay
                    + Interval::SECOND.duration()
                    + router::skew(PRIORITY_A, Interval::SECOND)
                    + Duration::from_millis(300),
                "{took:?}"
            );
            assert!(!addresses("b").contains(&format!("{VIRTUAL}/24")));
            // Killed without a word: b waits out its down interval.
            lab.forget();
            let killed = Instant::now();
            lab.kill(Member::A);
            let took = lab.said(Member::B, "became active") - killed;
            let down = router::down_interval(PRIORITY_B, Interval::SECOND);
            println!("followed a dead member in {took:?} (the down interval is {down:?})");
            // a's last advertisement fell up to an interval before the kill.
            assert!(
                took >= down.saturating_sub(Interval::SECOND.duration()),
                "{took:?}"
            );
            assert!(took <= down + Duration::from_millis(300), "{took:?}");
            assert!(addresses("b").contains(&format!("{VIRTUAL}/24")));
        },
    );
}

#[test]
#[ignore = "a measurement: run it with --ignored when ATOMOS_VRRP_KEEPALIVED names Debian's keepalived unpacked"]
fn keepalived_and_the_router_hold_one_virtual_address_between_them() {
    lab(
        "keepalived_and_the_router_hold_one_virtual_address_between_them",
        |lab| {
            let root = std::env::var(KEEPALIVED).expect("ATOMOS_VRRP_KEEPALIVED");
            let configuration = format!(
                "global_defs {{\n  vrrp_version 3\n  script_user root\n}}\n\
                 vrrp_instance lab {{\n  state BACKUP\n  interface lan\n  virtual_router_id {ID}\n  \
                 priority {PRIORITY_A}\n  advert_int 1\n  virtual_ipaddress {{\n    {VIRTUAL}/24\n  }}\n}}\n"
            );
            std::fs::write("/run/keepalived.conf", configuration).expect("written");
            // keepalived reads the options it was built with from its
            // package's /etc, laid over the machine's in the test's mount
            // namespace.
            run(
                "mount",
                &[
                    "-t",
                    "overlay",
                    "overlay",
                    "-o",
                    &format!("lowerdir={root}/etc:/etc"),
                    "/etc",
                ],
            );
            let keepalived = || Keepalived::start(&root);
            let first = keepalived();
            lab.start(Member::B, false);
            lab.said(Member::B, "became backup");
            let said = lab.within(WINDOW);
            assert!(!moved(&said), "{said:#?}");
            assert!(
                addresses("a").contains(&format!("{VIRTUAL}/24")),
                "{}",
                addresses("a")
            );
            // keepalived stopped: its priority of nought hands over.
            lab.forget();
            let left = Instant::now();
            first.terminate();
            let took = lab.said(Member::B, "became active") - left;
            println!("keepalived left, the router took over in {took:?}");
            println!("keepalived said:\n{}", first.ended());
            assert!(addresses("b").contains(&format!("{VIRTUAL}/24")));
            // keepalived back: it reads the router's advertisements and
            // preempts it.
            lab.forget();
            let back = Instant::now();
            let second = keepalived();
            let took = lab.said(Member::B, "became backup") - back;
            println!("keepalived back, the router stepped down in {took:?}");
            let said = lab.within(WINDOW);
            assert!(!moved(&said), "{said:#?}");
            lab.stop(Member::B);
            second.terminate();
            let log = second.ended();
            println!("keepalived said:\n{log}");
            assert!(!log.to_lowercase().contains("checksum"), "{log}");
        },
    );
}

/// keepalived running in a's namespace, what it says read as it says it:
/// a pipe nobody reads fills, and stalls it.
struct Keepalived {
    child: Child,
    said: Vec<JoinHandle<String>>,
}

impl Keepalived {
    /// Debian's keepalived unpacked at `root`, run with the lab's
    /// configuration.
    fn start(root: &str) -> Self {
        let mut child = Command::new("ip")
            .args(["netns", "exec", "a"])
            .arg(format!("{root}/usr/sbin/keepalived"))
            // In the foreground, to the console, in detail, VRRP alone
            // (`--dont-fork --log-console --log-detail --vrrp`).
            .args([
                "-n",
                "-l",
                "-D",
                "-P",
                "-f",
                "/run/keepalived.conf",
                "-p",
                "/run/keepalived.pid",
                "-r",
                "/run/keepalived-vrrp.pid",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|error| panic!("keepalived starts: {}", atomos_journal::said(&error)));
        let stdout = child.stdout.take().expect("a pipe");
        let stderr = child.stderr.take().expect("a pipe");
        let said = vec![
            std::thread::spawn(move || read_whole(stdout)),
            std::thread::spawn(move || read_whole(stderr)),
        ];
        Self { child, said }
    }

    /// Told to stop, as a machine stops it: it says it leaves.
    fn terminate(&self) {
        run("kill", &["-TERM", &self.child.id().to_string()]);
    }

    /// Ended, and everything it said.
    fn ended(mut self) -> String {
        self.child.wait().expect("keepalived ends");
        self.said
            .into_iter()
            .map(|reader| reader.join().expect("its output is read"))
            .collect()
    }
}

/// Everything `pipe` carries until it closes.
fn read_whole(mut pipe: impl std::io::Read) -> String {
    let mut said = String::new();
    pipe.read_to_string(&mut said)
        .expect("keepalived's output is text");
    said
}
