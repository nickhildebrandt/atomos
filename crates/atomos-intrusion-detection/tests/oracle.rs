// SPDX-License-Identifier: Apache-2.0

//! The engine's reading of a link's DHCP server against the programs that
//! speak it, Debian's as an image installs them (decision 0077): Kea, the
//! DHCP server an atomos router runs, here a foreign one, serving
//! busybox's client over a bridge of the test's own -- the switch a router
//! is plugged into -- whose third port is the router's card, which the
//! engine's capture reads (roadmap M5.285). The test runs itself again as
//! root of a user, mount and network namespace of its own, where every
//! card is its own.
//!
//! A client that does not ask to be answered by broadcast is answered by
//! Kea's unicast, which the bridge, having learned the client's card from
//! its discovery, carries to the client's port alone: the router never
//! hears Kea's offer, and finds Kea all the same by the client's broadcast
//! request that names it (RFC 2131 section 4.3.2). A client that asks to
//! be answered by broadcast lets the router hear Kea itself, its lease
//! the finding's lifetime.
//!
//! What a switch carries to the client's port alone the router never
//! hears, and no client's request names its server for: Kea's unicast
//! acknowledgement of a client rebooting into its address, or rebinding
//! (its request broadcast without option 54, RFC 2131 section 4.3.6),
//! everything of a renewal, whose request goes to Kea by unicast (section
//! 4.4.5), and its refusal of a client without the broadcast flag, which
//! Kea 2.6 sends to the broadcast address in a frame to that client's
//! card alone (section 4.1 names the address, no card). What it hears is
//! an acknowledgement or a refusal of a client that set the broadcast
//! flag. Those seven requests -- the last a heard one after every other,
//! so that none unheard came late -- are asserted from the frames each
//! card heard, so that a decoder blind to acknowledgements cannot pass.
//!
//! No router advertisement is asked of a program here: no IPv6 router of
//! Debian's is among the pinned oracles (radvd is not), and the engine's
//! namespace test (`tests/capture.rs`) sends one written by
//! `atomos-packet`.

use std::io::{BufRead as _, BufReader};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::OwnedFd;
use std::process::{Child, Stdio};
use std::sync::mpsc;
use std::time::Instant;

use atomos_dhcp::message::{self as dhcp, HardwareAddress, Kind, Message};
use atomos_interface_name::InterfaceName;
use atomos_intrusion_detection::capture::reader::direction;
use atomos_intrusion_detection::decode::link::{Direction, Evidence, Role};
use atomos_intrusion_detection::decode::{Transport, read};
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::servers::{Change, LEAST, Servers, Until};
use atomos_intrusion_detection::{Moment, SECOND};
use atomos_packet::checksum::ipv4_pseudo_header;
use atomos_packet::{ethernet, ipv4, protocol, udp};
use atomos_syscall::net::filter::{Filter, Instruction};
use atomos_syscall::net::{self, RecvFlags, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall_process::Errno;
use atomos_syscall_process::netdevice::name_to_index;
use atomos_testkit::timeout::Timeout;

/// Set where the test runs inside its namespace.
const INSIDE: &str = "ATOMOS_INTRUSION_DETECTION_ORACLE_INSIDE";

/// Kea's address, on its own card.
const KEA_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// The router's own address on the network: another than Kea's.
const ROUTER_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

/// The client's card.
const CLIENT: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

/// Kea's card.
const KEA_CARD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x00, 0x01];

/// Kea's lease, in seconds: the finding's lifetime where its answers are
/// heard.
const LEASE: u64 = 7;

/// Kea's configuration: one network, leases of [`LEASE`] seconds.
const KEA: &str = r#"{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "kea" ], "dhcp-socket-type": "raw" },
    "lease-database": { "type": "memfile", "persist": false },
    "authoritative": true,
    "valid-lifetime": 7,
    "renew-timer": 3,
    "rebind-timer": 5,
    "subnet4": [
      { "id": 1, "subnet": "192.0.2.0/24",
        "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ] }
    ],
    "loggers": [
      { "name": "kea-dhcp4", "severity": "DEBUG", "debuglevel": 50,
        "output-options": [ { "output": "stdout" } ] }
    ]
  }
}
"#;

/// Runs `inside` as root of a user, mount and network namespace of its
/// own, the pinned programs laid over the machine's: the test `name` runs
/// itself again there.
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

/// The switch: a bridge `segment` with a port for Kea, one for the
/// client and one for the router, each the end of a wire whose other end
/// is the card `kea`, `client` or `router`; Kea's card holding its address.
fn switch() {
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["link", "add", "segment", "type", "bridge"]);
    for (card, address) in [
        ("kea", Some("52:54:00:00:00:01")),
        ("client", Some("52:54:00:12:34:56")),
        ("router", None),
    ] {
        let port = format!("{card}-port");
        let mut arguments = vec!["link", "add", card];
        if let Some(address) = address {
            arguments.extend(["address", address]);
        }
        arguments.extend(["type", "veth", "peer", "name", &port]);
        run("ip", &arguments);
        run("ip", &["link", "set", &port, "master", "segment"]);
        run("ip", &["link", "set", &port, "up"]);
        run("ip", &["link", "set", card, "up"]);
    }
    run("ip", &["link", "set", "segment", "up"]);
    run("ip", &["address", "add", "192.0.2.1/24", "dev", "kea"]);
    for card in ["kea", "client", "router"] {
        atomos_testkit::card::transmitting(card)
            .unwrap_or_else(|error| panic!("{card}: {}", atomos_error::said(&error)));
    }
}

/// The address Kea keeps for the client's card.
const RESERVED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 150);

/// Kea's configuration with the client's card's address kept for it at
/// [`RESERVED`], and Kea named as its router and resolver: leases of ten
/// minutes.
const KEA_RESERVING: &str = r#"{
  "Dhcp4": {
    "interfaces-config": { "interfaces": [ "kea" ], "dhcp-socket-type": "raw" },
    "lease-database": { "type": "memfile", "persist": false },
    "authoritative": true,
    "valid-lifetime": 600,
    "subnet4": [
      { "id": 1, "subnet": "192.0.2.0/24",
        "pools": [ { "pool": "192.0.2.100 - 192.0.2.199" } ],
        "reservations": [ { "hw-address": "52:54:00:12:34:56", "ip-address": "192.0.2.150" } ],
        "option-data": [
          { "name": "routers", "data": "192.0.2.1" },
          { "name": "domain-name-servers", "data": "192.0.2.1" } ] }
    ],
    "loggers": [
      { "name": "kea-dhcp4", "severity": "DEBUG", "debuglevel": 50,
        "output-options": [ { "output": "stdout" } ] }
    ]
  }
}
"#;

/// Kea started on its card with `configuration`, once it says it serves:
/// its output read as it writes it, each line further on the receiver.
fn kea(configuration: &str) -> (Child, mpsc::Receiver<String>) {
    std::fs::write("/run/kea-dhcp4.conf", configuration).expect("Kea's configuration written");
    let mut kea = atomos_testkit::run::command("kea-dhcp4")
        .args(["-c", "/run/kea-dhcp4.conf"])
        .env("KEA_LOCKFILE_DIR", "none")
        .env("KEA_PIDFILE_DIR", "/run")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("Kea started");
    let output = kea.stdout.take().expect("Kea's output");
    let (lines, said) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Timeout::Start.duration();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match said.recv_timeout(left) {
            Ok(line) if line.contains("DHCP4_STARTED ") => return (kea, said),
            Ok(_) => {}
            Err(_) => {
                let _ = kea.kill();
                let _ = kea.wait();
                panic!("Kea never said it started");
            }
        }
    }
}

/// A packet socket of every frame on the router's card, as the
/// reconciler makes one for a network's capture: bound, not waiting.
fn capture() -> OwnedFd {
    card_socket("router", Waiting::Returns)
}

/// A packet socket of every frame on `card`, bound, `waiting` so.
fn card_socket(card: &str, waiting: Waiting) -> OwnedFd {
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let name = InterfaceName::read(card.as_bytes()).expect("a card's name");
    let index = name_to_index(&probe, &name).expect("the card");
    let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        waiting,
    )
    .expect("a packet socket")
}

/// The DHCP message `frame` carries from a server's port, where it
/// carries one.
fn answer_in(frame: &[u8]) -> Option<Message> {
    let Transport::Udp(datagram) = read(frame, None).transport else {
        return None;
    };
    (datagram.source_port == dhcp::SERVER_PORT)
        .then(|| dhcp::read(datagram.payload).ok())
        .flatten()
}

/// The client's card listening for the answer of transaction
/// `transaction`: the receiver its answer comes on, once it is heard. The
/// socket waits on a thread of its own, so that the test waits on the
/// receiver by its deadline.
fn answer_awaited(transaction: u32) -> mpsc::Receiver<Message> {
    let socket = card_socket("client", Waiting::Blocks);
    let (heard, answer) = mpsc::channel();
    std::thread::spawn(move || {
        let mut frame = vec![0_u8; 65_536];
        while let Ok((length, _, _)) = net::recvfrom(&socket, &mut frame, RecvFlags::empty()) {
            if let Some(message) = answer_in(&frame[..length])
                && message.transaction == transaction
            {
                let _ = heard.send(message);
                return;
            }
        }
    });
    answer
}

/// A frame from the client's card to the card `to`, from `source` port 68
/// to `destination` port 67, carrying `message`.
fn client_frame(
    to: [u8; 6],
    (source, destination): (Ipv4Addr, Ipv4Addr),
    message: &Message,
) -> Vec<u8> {
    let data = message.bytes();
    let length = u16::try_from(8 + data.len()).expect("short");
    let datagram = udp::Header {
        source_port: dhcp::CLIENT_PORT,
        destination_port: dhcp::SERVER_PORT,
        length,
        checksum: 0,
    }
    .sealed(
        ipv4_pseudo_header(source, destination, protocol::UDP, length),
        &data,
    )
    .write(&data);
    let packet = ipv4::Header {
        version: ipv4::VERSION,
        header_words: 5,
        type_of_service: 0,
        total_length: u16::try_from(20 + datagram.len()).expect("short"),
        identification: 1,
        fragment: 0,
        time_to_live: 64,
        protocol: protocol::UDP,
        checksum: 0,
        source,
        destination,
    }
    .sealed(&[])
    .write(&[], &datagram);
    ethernet::write(to, CLIENT, ethernet::IPV4, &packet)
}

/// busybox's client leasing on its card, answered by broadcast where
/// `broadcast` asks for it, until it has its lease; what Kea said since
/// told where it has none.
fn client_leases(broadcast: bool, kea: &mpsc::Receiver<String>) {
    let mut arguments = vec![
        "udhcpc",
        "-i",
        "client",
        "-n",
        "-q",
        "-t",
        "6",
        "-T",
        "1",
        "-s",
        "/bin/true",
    ];
    if broadcast {
        arguments.push("-B");
    }
    let out = atomos_testkit::run::command("busybox")
        .args(&arguments)
        .output()
        .expect("busybox's client ran");
    let since: Vec<String> = kea.try_iter().collect();
    assert!(
        out.status.success(),
        "no lease: {}\nKea said:\n{}",
        String::from_utf8_lossy(&out.stderr),
        since.join("\n")
    );
}

/// Every frame the router's card heard, taken in by `servers` on its
/// network at `now`, each by the way it came: the changes they made.
fn heard(socket: &OwnedFd, servers: &mut Servers, now: Moment) -> Vec<Change> {
    let mut changes = Vec::new();
    let mut frame = vec![0_u8; 65_536];
    loop {
        match net::recvfrom(socket, &mut frame, RecvFlags::empty()) {
            Ok((length, _, from)) => {
                let packet = read(&frame[..length], None);
                changes.extend(servers.observe(NetworkId(0), &packet, direction(from), now));
            }
            Err(Errno::AGAIN) => return changes,
            Err(error) => panic!("the router's card unread: {}", atomos_error::said(&error)),
        }
    }
}

/// The router's network, where it holds [`ROUTER_ADDRESS`].
fn servers() -> Servers {
    let mut networks = Networks::new();
    networks
        .add(
            Network::new("household", vec!["192.0.2.0/24".parse().expect("a prefix")])
                .on("02:00:00:00:00:fe", vec![ROUTER_ADDRESS])
                .serving(Vec::new()),
        )
        .expect("added");
    Servers::new(&networks)
}

/// Verifies: REQ-IDS-39, REQ-IDS-40. Technique: scenario, state
/// transition. Oracle: Kea 2.6 and busybox's udhcpc as Debian ships them
/// (decision 0077), speaking RFC 2131 over a Linux bridge: a client
/// answered by unicast names Kea in its broadcast request, which the
/// router hears though Kea's answers never reach it; a client answered by
/// broadcast lets the router hear Kea's own offer, from Kea's card, and
/// the finding ends once Kea's lease and the least time after its last
/// frame have passed, never before.
#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, busybox and ip, and unshare, and the mechanism stage runs it"]
fn kea_is_found_by_a_client_s_choice_or_by_its_own_broadcast_offer() {
    namespaced(
        "kea_is_found_by_a_client_s_choice_or_by_its_own_broadcast_offer",
        kea_is_found,
    );
}

/// [`kea_is_found_by_a_client_s_choice_or_by_its_own_broadcast_offer`]
/// inside its namespace.
fn kea_is_found() {
    switch();
    let (mut kea, said) = kea(KEA);
    let socket = capture();
    // Answered by unicast: Kea's answers go to the client's port alone.
    let mut chosen = servers();
    client_leases(false, &said);
    let changes = heard(&socket, &mut chosen, Moment(0));
    let kea_address = IpAddr::V4(KEA_ADDRESS);
    assert!(
        changes.iter().any(|change| matches!(
            change,
            Change::Raised { role: Role::DhcpServer, server, first: true, .. }
                if server.address == kea_address
                    && server.evidence == Evidence::Named(CLIENT)
                    && server.until == Until::Unsaid
        )),
        "{changes:?}"
    );
    assert!(
        changes.iter().all(|change| !matches!(
            change,
            Change::Raised { server, .. } if server.evidence == Evidence::Sent(KEA_CARD)
        )),
        "Kea's unicast heard: {changes:?}"
    );
    // Answered by broadcast: Kea's own offer, its lease the finding's end.
    let mut offered = servers();
    client_leases(true, &said);
    let changes = heard(&socket, &mut offered, Moment(0));
    assert!(
        matches!(
            changes.first(),
            Some(Change::Raised { role: Role::DhcpServer, server, first: true, .. })
                if server.address == kea_address
                    && server.evidence == Evidence::Sent(KEA_CARD)
                    && server.until == Until::At(Moment(LEASE * SECOND))
        ),
        "{changes:?}"
    );
    assert_eq!(offered.expire(Moment(LEASE * SECOND)), []);
    assert_eq!(offered.expire(Moment(LEAST - 1)), []);
    assert!(matches!(
        offered.expire(Moment(LEAST)).as_slice(),
        [Change::Cleared {
            role: Role::DhcpServer,
            unkept: 0,
            ..
        }]
    ));
    let _ = kea.kill();
    let _ = kea.wait();
}

/// Verifies: REQ-IDS-39. Technique: scenario, partition. Oracle: Kea 2.6
/// as Debian ships it (decision 0077), over a Linux bridge, and RFC 2131
/// section 4.1 (a server unicasts its acknowledgement to `ciaddr`, or to
/// the client's card and `yiaddr` where the broadcast flag is clear,
/// broadcasts it where the flag is set, and sends every refusal to
/// 0xffffffff), section 4.3.6 (a client rebooting or rebinding broadcasts
/// its request without option 54) and section 4.4.5 (a renewing client's
/// request goes to its server by unicast): of Kea's answers to the
/// client's requests, the router's card hears the acknowledgement and the
/// refusal of a client that asked for a broadcast, each said by Kea's
/// card, and never the acknowledgement of a client rebooting or rebinding
/// without the flag, nor anything of a renewal, which the client takes all
/// the same, nor the refusal of a client without the flag, which Kea sends
/// to 0xffffffff in a frame to the client's card alone -- what the watch
/// cannot see, as its module and the finding control-plane-at-the-switch
/// say. Each case asserts the frames the router's card heard, so that a
/// decoder blind to acknowledgements cannot pass it, a heard answer
/// waited for; and a last answer heard, which Kea sends after every
/// other, shows that no unheard one came late.
#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, busybox and ip, and unshare, and the mechanism stage runs it"]
fn kea_s_unicast_answers_to_a_client_that_names_no_server_are_never_heard_its_broadcasts_are() {
    namespaced(
        "kea_s_unicast_answers_to_a_client_that_names_no_server_are_never_heard_its_broadcasts_are",
        kea_answers_heard_and_unheard,
    );
}

/// One request of the client's to Kea, and what came of it: the client's
/// own answer, and the changes and answers the router's card heard.
struct Asked {
    answer: Message,
    changes: Vec<Change>,
    heard: Vec<(Kind, u32)>,
}

/// Every frame the router's card hears from now on, with the way it came:
/// the receiver they come on. The socket waits on a thread of its own, so
/// that the test waits on the receiver by its deadline.
fn router_frames() -> mpsc::Receiver<(Vec<u8>, Direction)> {
    let socket = card_socket("router", Waiting::Blocks);
    let (heard, frames) = mpsc::channel();
    std::thread::spawn(move || {
        let mut frame = vec![0_u8; 65_536];
        while let Ok((length, _, from)) = net::recvfrom(&socket, &mut frame, RecvFlags::empty()) {
            if heard
                .send((frame[..length].to_vec(), direction(from)))
                .is_err()
            {
                return;
            }
        }
    });
    frames
}

/// `message`, of transaction `transaction`, sent from the client's card
/// to the card `to` from `source` to `destination`: what came of it, the
/// router's card's frames read until the client's answer among them where
/// `heard` says it comes, and those come by then where not.
fn asked(
    router: &mpsc::Receiver<(Vec<u8>, Direction)>,
    (transaction, heard): (u32, bool),
    to: [u8; 6],
    addresses: (Ipv4Addr, Ipv4Addr),
    message: &Message,
) -> Asked {
    let awaited = answer_awaited(transaction);
    let sending = card_socket("client", Waiting::Returns);
    let frame = client_frame(to, addresses, message);
    assert_eq!(net::send(&sending, &frame), Ok(frame.len()));
    let deadline = Instant::now() + Timeout::Answer.duration();
    let answer = awaited
        .recv_timeout(Timeout::Answer.duration())
        .unwrap_or_else(|_| panic!("Kea answered nothing to {transaction:#x}"));
    let mut servers = servers();
    let mut asked = Asked {
        answer,
        changes: Vec::new(),
        heard: Vec::new(),
    };
    let mut take = |asked: &mut Asked, (frame, came): (Vec<u8>, Direction)| {
        let packet = read(&frame, None);
        asked
            .changes
            .extend(servers.observe(NetworkId(0), &packet, came, Moment(0)));
        asked
            .heard
            .extend(answer_in(&frame).map(|message| (message.kind, message.transaction)));
    };
    let wanted = (asked.answer.kind, transaction);
    while heard && !asked.heard.contains(&wanted) {
        let left = deadline.saturating_duration_since(Instant::now());
        match router.recv_timeout(left) {
            Ok(frame) => take(&mut asked, frame),
            Err(error) => panic!(
                "the router's card never heard {wanted:?} ({}): {:?}",
                atomos_error::said(&error),
                asked.heard
            ),
        }
    }
    for frame in router.try_iter() {
        take(&mut asked, frame);
    }
    asked
}

/// A request of the client's of transaction `transaction`, from `held`,
/// asking for `requested` where given, answered by broadcast where
/// `broadcast` asks for it; no server named.
fn requesting(
    transaction: u32,
    held: Ipv4Addr,
    requested: Option<Ipv4Addr>,
    broadcast: bool,
) -> Message {
    let mut message = Message::new(Kind::Request, transaction, HardwareAddress(CLIENT));
    message.client_address = held;
    message.broadcast = broadcast;
    if let Some(requested) = requested {
        message.options.insert(
            atomos_dhcp::option::REQUESTED_ADDRESS,
            requested.octets().to_vec(),
        );
    }
    message
}

/// That Kea answered `asked` by `kind`, and the router's card heard it and
/// said Kea by Kea's own card.
fn said_by_kea(asked: &Asked, kind: Kind) {
    assert_eq!(asked.answer.kind, kind);
    assert!(
        asked.changes.iter().any(|change| matches!(
            change,
            Change::Raised { role: Role::DhcpServer, server, first: true, .. }
                if server.address == IpAddr::V4(KEA_ADDRESS)
                    && server.evidence == Evidence::Sent(KEA_CARD)
        )),
        "{:?}",
        asked.changes
    );
}

/// That the client took Kea's answer to `asked`, of transaction
/// `transaction` -- its reserved address and Kea as its router, where it
/// is an acknowledgement --, and the router's card heard none of it and
/// said nothing.
fn unheard(asked: &Asked, transaction: u32) {
    if asked.answer.kind == Kind::Ack {
        assert_eq!(asked.answer.your_address, RESERVED);
        assert_eq!(
            asked.answer.options.get(atomos_dhcp::option::ROUTER),
            Some(&KEA_ADDRESS.octets()[..])
        );
    }
    assert!(
        asked.heard.iter().all(|(_, heard)| *heard != transaction),
        "{:?}",
        asked.heard
    );
    assert!(asked.changes.is_empty(), "{:?}", asked.changes);
}

/// [`kea_s_unicast_answers_to_a_client_that_names_no_server_are_never_heard_its_broadcasts_are`]
/// inside its namespace.
fn kea_answers_heard_and_unheard() {
    switch();
    let (mut kea, said) = kea(KEA_RESERVING);
    let router = router_frames();
    // The client's lease, as busybox's client takes it; then nothing of it
    // left on the router's card.
    client_leases(false, &said);
    let _ = router.try_iter().count();
    let broadcast = ([0xff; 6], (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST));
    // Rebooting into its address, no flag: Kea's unicast, unheard.
    let rebooting = asked(
        &router,
        (0x6868_0001, false),
        broadcast.0,
        broadcast.1,
        &requesting(0x6868_0001, Ipv4Addr::UNSPECIFIED, Some(RESERVED), false),
    );
    unheard(&rebooting, 0x6868_0001);
    // The same with the broadcast flag: heard, said by Kea's card.
    let flagged = asked(
        &router,
        (0x6868_0002, true),
        broadcast.0,
        broadcast.1,
        &requesting(0x6868_0002, Ipv4Addr::UNSPECIFIED, Some(RESERVED), true),
    );
    said_by_kea(&flagged, Kind::Ack);
    // Rebooting into an address not the client's: refused, to the
    // client's card alone; with the flag, to every card.
    let other = Some(Ipv4Addr::new(192, 0, 2, 160));
    let refused = asked(
        &router,
        (0x6868_0003, false),
        broadcast.0,
        broadcast.1,
        &requesting(0x6868_0003, Ipv4Addr::UNSPECIFIED, other, false),
    );
    assert_eq!(refused.answer.kind, Kind::Nak);
    unheard(&refused, 0x6868_0003);
    let flagged_refusal = asked(
        &router,
        (0x6868_0007, true),
        broadcast.0,
        broadcast.1,
        &requesting(0x6868_0007, Ipv4Addr::UNSPECIFIED, other, true),
    );
    said_by_kea(&flagged_refusal, Kind::Nak);
    // Rebinding: its address held, the request broadcast, the answer
    // unicast to it.
    run("ip", &["address", "add", "192.0.2.150/24", "dev", "client"]);
    let rebinding = asked(
        &router,
        (0x6868_0004, false),
        broadcast.0,
        (RESERVED, Ipv4Addr::BROADCAST),
        &requesting(0x6868_0004, RESERVED, None, false),
    );
    unheard(&rebinding, 0x6868_0004);
    // Renewing: the request itself unicast to Kea's card.
    let renewing = asked(
        &router,
        (0x6868_0005, false),
        KEA_CARD,
        (RESERVED, KEA_ADDRESS),
        &requesting(0x6868_0005, RESERVED, None, false),
    );
    unheard(&renewing, 0x6868_0005);
    // A last answer the router's card hears, which Kea sends after every
    // answer before it: none of those unheard came late.
    let last = asked(
        &router,
        (0x6868_0006, true),
        broadcast.0,
        (RESERVED, Ipv4Addr::BROADCAST),
        &requesting(0x6868_0006, Ipv4Addr::UNSPECIFIED, Some(RESERVED), true),
    );
    said_by_kea(&last, Kind::Ack);
    let every: Vec<(Kind, u32)> = [
        rebooting,
        flagged,
        refused,
        flagged_refusal,
        rebinding,
        renewing,
        last,
    ]
    .into_iter()
    .flat_map(|asked| asked.heard)
    .collect();
    for transaction in [0x6868_0001, 0x6868_0003, 0x6868_0004, 0x6868_0005] {
        assert!(
            every.iter().all(|(_, heard)| *heard != transaction),
            "{transaction:#x} heard: {every:?}"
        );
    }
    let _ = kea.kill();
    let _ = kea.wait();
}
