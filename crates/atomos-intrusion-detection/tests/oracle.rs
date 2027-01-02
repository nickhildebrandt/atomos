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

use atomos_interface_name::InterfaceName;
use atomos_intrusion_detection::capture::reader::direction;
use atomos_intrusion_detection::decode::link::{Evidence, Role};
use atomos_intrusion_detection::decode::read;
use atomos_intrusion_detection::network::{Network, NetworkId, Networks};
use atomos_intrusion_detection::servers::{Change, Servers, Until};
use atomos_intrusion_detection::{Moment, SECOND};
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

/// Kea started on its card, once it says it serves: its output read as it
/// writes it, each line further on the receiver.
fn kea() -> (Child, mpsc::Receiver<String>) {
    std::fs::write("/run/kea-dhcp4.conf", KEA).expect("Kea's configuration written");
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
    let probe = net::socket(net::AddressFamily::INET, SocketType::DGRAM, None).expect("made");
    let router = InterfaceName::read(b"router").expect("a card's name");
    let index = name_to_index(&probe, &router).expect("the router's card");
    let everything = Filter::new(&[Instruction::accept()]).expect("a filter");
    net::packet_socket(
        SocketType::RAW,
        &SocketAddrLink::new(eth::ALL, index, [0; 6]),
        &everything,
        Waiting::Returns,
    )
    .expect("a packet socket")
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
            Ok((came, from)) => {
                let packet = read(&frame[..came.length], None);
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
/// the finding ends when Kea's lease does, never before.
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
    let (mut kea, said) = kea();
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
    assert_eq!(offered.expire(Moment(LEASE * SECOND - 1)), []);
    assert!(matches!(
        offered.expire(Moment(LEASE * SECOND)).as_slice(),
        [Change::Cleared {
            role: Role::DhcpServer,
            unkept: 0,
            ..
        }]
    ));
    let _ = kea.kill();
    let _ = kea.wait();
}
