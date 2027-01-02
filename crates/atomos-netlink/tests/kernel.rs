// SPDX-License-Identifier: Apache-2.0

//! The kernel's own answers, framed and read by `atomos-netlink`: a request
//! sent on a netlink socket of the test's network namespace, and what the
//! kernel says to it -- a dump of its links, a refusal with its errno and,
//! where the socket asked, its words and the attribute it refused; the
//! generic controller's families, ethtool's answers about the loopback and
//! its refusals, and `nf_tables`' refusal of a process without privilege;
//! and the sockets' diagnostics of the namespace, this process's own
//! sockets among them. The test's process has no capability: every
//! request here is one any process may make.
//!
//! Nothing is waited for: the kernel queues the first part of an answer
//! within the `sendto` that asks for it (`netlink_unicast` runs the
//! handler in the sender's context) and each further part of a dump within
//! the receive before it (`netlink_recvmsg` calls `netlink_dump`), so the
//! socket never blocks, and an answer the reader never ends fails at once
//! as nothing come -- no timeout to set (CONTRIBUTING §5d rules 35, 38).

use std::collections::{BTreeMap, BTreeSet};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::net::UnixListener;

use atomos_netlink::attributes::Writer;
use atomos_netlink::diagnostics::{self, Asked, Diagnostics, KernelSocket, Transport, UnixName};
use atomos_netlink::ethtool::{self, Device, Ethtool};
use atomos_netlink::flags::{ACKNOWLEDGE, CREATE, DUMP, EXCLUSIVE};
use atomos_netlink::generic::controller::{self, Controller, Families};
use atomos_netlink::generic::{Command, Family, Generic};
use atomos_netlink::nftables::{NfTables, Tables};
use atomos_netlink::route::{
    self, AddressMessage, KernelKind, KernelLink, LinkMessage, NeighbourMessage, NeighbourState,
    ObservedRule, OperationalState, RouteMessage, RouteNetlinkMessage, RuleMessage, bond,
    link_attribute, link_information, veth, vlan,
};
use atomos_netlink::{Error, Explanation, Heard, Payload, Readable, Requests};
use atomos_network_plan::{BondMode, MacvlanMode};
use atomos_syscall::net::netlink::{SocketAddrNetlink, Switch};
use atomos_syscall::net::{Protocol, RecvFlags, Waiting};
use atomos_syscall_process::Errno;

/// A netlink socket of `protocol`, bound, whose calls never wait.
fn socket(protocol: Protocol) -> OwnedFd {
    let socket =
        atomos_syscall::net::netlink::socket(protocol, Waiting::Returns).expect("a netlink socket");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    socket
}

/// A route netlink socket, bound, whose calls never wait.
fn route() -> OwnedFd {
    socket(atomos_syscall::net::netlink::ROUTE)
}

/// A socket of `protocol` that asks the kernel to say why it refuses
/// (`NETLINK_EXT_ACK`) and to check a dump's request whole
/// (`NETLINK_GET_STRICT_CHK`).
fn explaining(protocol: Protocol) -> OwnedFd {
    let socket = socket(protocol);
    for switch in [Switch::ExtendedAcknowledgement, Switch::StrictCheck] {
        atomos_syscall::net::netlink::set_switch(&socket, switch, true).expect("switched");
    }
    socket
}

/// Sends `message` with `flags` (`NLM_F_REQUEST` is the framer's) and reads
/// its answer to its end, handing each message of it to `each`.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn asked<Q: Payload, T: Readable>(
    socket: &OwnedFd,
    requests: &mut Requests,
    message: &Q,
    flags: u16,
    mut each: impl FnMut(T),
) -> Result<Heard, Error> {
    let request = requests.framed(message, flags);
    atomos_syscall::net::sendto(socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let size = atomos_syscall::net::recv(socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        match answer.read(&buffer[..size], &mut each)? {
            Heard::Continues => {}
            heard => return Ok(heard),
        }
    }
}

/// Verifies: REQ-NETLINK-1, REQ-NETLINK-3, REQ-NETLINK-6. Technique: scenario. Oracle: observation.
/// The kernel reads the request as framed and dumps its links to the end:
/// the loopback is among them, named `lo`, as every network namespace has
/// it, and the reader ends the answer where the kernel ended it.
#[test]
fn the_kernel_dumps_its_links_to_a_request_framed_here_and_the_loopback_is_among_them() {
    let socket = route();
    let mut requests = Requests::default();
    let mut links = Vec::new();
    let heard = asked(
        &socket,
        &mut requests,
        &RouteNetlinkMessage::GetLink(LinkMessage::default()),
        DUMP,
        |message| {
            if let RouteNetlinkMessage::NewLink(link) = message {
                links.extend(atomos_netlink::route::link(&link));
            }
        },
    )
    .expect("the links");
    assert_eq!(heard, Heard::Dumped);
    let lo = links
        .iter()
        .find(|link| link.name == "lo")
        .expect("the loopback");
    // The loopback is the first link of every namespace.
    assert_eq!(lo.index, 1);
    // The request after it is numbered on, and the kernel answers it too.
    let heard = asked(
        &socket,
        &mut requests,
        &RouteNetlinkMessage::GetLink(LinkMessage::default()),
        DUMP,
        |_: RouteNetlinkMessage| {},
    )
    .expect("the links again");
    assert_eq!(heard, Heard::Dumped);
}

/// Verifies: REQ-NETLINK-3. Technique: partition. Oracle: observation.
/// A link the namespace does not have is refused by the kernel, and the
/// reader says the refusal with the kernel's errno, `ENODEV`.
#[test]
fn the_kernel_s_refusal_is_read_with_its_errno() {
    let socket = route();
    let mut requests = Requests::default();
    let absent = LinkMessage {
        index: u32::MAX >> 1,
        ..LinkMessage::default()
    };
    let refused = asked(
        &socket,
        &mut requests,
        &RouteNetlinkMessage::GetLink(absent),
        0,
        |_: RouteNetlinkMessage| {},
    )
    .expect_err("no such link");
    assert_eq!(refused.errno(), Some(Errno::NODEV.raw_os_error()));
}

/// The extended acknowledgement of a refusal.
fn explanation(refused: &Error) -> &Explanation {
    let Error::Refused { explanation, .. } = refused else {
        panic!("a refusal: {refused:?}");
    };
    explanation
}

/// Verifies: REQ-NETLINK-27, REQ-SYSCALL-104. Technique: partition. Oracle: specification.
/// A dump of links filtered by a link's index, which link dumps do not
/// filter by: a socket that asked for strict checks is refused with
/// `EINVAL`, and the kernel's words and the offending header field said
/// (`rtnl_valid_dump_ifinfo_req`); one that did not is answered whole,
/// the filter passed over.
#[test]
fn a_strict_dump_s_filter_the_kernel_does_not_know_is_refused_and_said() {
    let filtered = RouteNetlinkMessage::GetLink(LinkMessage {
        index: 1,
        ..LinkMessage::default()
    });
    let refused = asked(
        &explaining(atomos_syscall::net::netlink::ROUTE),
        &mut Requests::default(),
        &filtered,
        DUMP,
        |_: RouteNetlinkMessage| {},
    )
    .expect_err("refused");
    assert_eq!(refused.errno(), Some(Errno::INVAL.raw_os_error()));
    assert_eq!(
        explanation(&refused).message.as_deref(),
        Some("Filter by device index not supported for link dumps")
    );
    let heard = asked(
        &route(),
        &mut Requests::default(),
        &filtered,
        DUMP,
        |_: RouteNetlinkMessage| {},
    );
    assert_eq!(heard.expect("answered"), Heard::Dumped);
}

/// The family named `name`, as the controller answers for it.
fn family(socket: &OwnedFd, name: &str) -> Result<Controller, Error> {
    let mut found = Vec::new();
    asked(
        socket,
        &mut Requests::default(),
        &controller::family(name).expect("written"),
        ACKNOWLEDGE,
        |answer: Generic<Controller>| found.push(answer.message),
    )?;
    Ok(found.pop().expect("the family"))
}

/// Verifies: REQ-NETLINK-22, REQ-NETLINK-21. Technique: partition. Oracle: specification.
/// The controller says ethtool's number, version and its group `monitor`
/// (`ETHTOOL_GENL_NAME`, `_VERSION`, `_MCGRP_MONITOR_NAME`), and itself by
/// its fixed number; a family the kernel has not is refused with
/// `ENOENT`.
#[test]
fn the_controller_says_each_family_by_its_name_and_refuses_one_not_there() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    let mut families = Families::new();
    let ethtool = family(&generic, Ethtool::NAME).expect("ethtool");
    families.heard(&ethtool);
    let known = families.resolved("ethtool").expect("known");
    assert!(known.number >= controller::NUMBER, "{}", known.number);
    assert_eq!(known.version, 1);
    assert!(families.group("ethtool", ethtool::MONITOR).is_some());
    let Controller::Family(itself) = family(&generic, Controller::NAME).expect("nlctrl") else {
        panic!("a family");
    };
    assert_eq!(itself.number, controller::NUMBER);
    assert_eq!(itself.groups.get("notify"), Some(&controller::NOTIFY));
    let refused = family(&generic, "atomos-none").expect_err("no such family");
    assert_eq!(refused.errno(), Some(Errno::NOENT.raw_os_error()));
}

/// `command` of ethtool, asked of the family's number on `socket`; its
/// answer's messages.
fn ethtool(socket: &OwnedFd, command: Command) -> Result<Vec<Ethtool>, Error> {
    let Controller::Family(family) = family(socket, Ethtool::NAME)? else {
        panic!("a family");
    };
    let mut answered = Vec::new();
    asked(
        socket,
        &mut Requests::default(),
        &command.to(family.number),
        // An answer ends at its acknowledgement: a request's reply is no
        // dump, and has no end of its own.
        ACKNOWLEDGE,
        |answer: Generic<Ethtool>| answered.push(answer.message),
    )?;
    Ok(answered)
}

/// Verifies: REQ-NETLINK-23. Technique: partition. Oracle: specification.
/// The loopback's features as the kernel's `loopback.c` and
/// `NETIF_F_NEVER_CHANGE` fix them: `loopback` on and not the driver's to
/// change and not fixed, `vlan-challenged` fixed, as for every card; its
/// link up (`always_on`); asked by name and by index alike.
#[test]
fn the_loopback_s_features_and_link_are_read_by_name_and_by_index() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    for device in [Device::Name("lo"), Device::Index(1)] {
        let answered =
            ethtool(&generic, ethtool::features_of(device).expect("written")).expect("features");
        let [Ethtool::Features(features)] = answered.as_slice() else {
            panic!("one answer: {answered:?}");
        };
        assert_eq!(
            (features.card.index, features.card.name.as_str()),
            (1, "lo")
        );
        assert_eq!(features.active.named("loopback"), Some(true));
        assert_eq!(features.changeable.named("loopback"), Some(false));
        assert_eq!(features.fixed.named("loopback"), Some(false));
        assert_eq!(features.fixed.named("vlan-challenged"), Some(true));
    }
    let answered = ethtool(
        &generic,
        ethtool::link_state_of(Device::Name("lo")).expect("written"),
    )
    .expect("the link state");
    let [Ethtool::LinkState(state)] = answered.as_slice() else {
        panic!("one answer: {answered:?}");
    };
    assert_eq!(state.link, Some(true));
}

/// Verifies: REQ-NETLINK-23, REQ-NETLINK-27. Technique: partition. Oracle: specification.
/// The kernel's refusals: a driver without an operation -- the loopback
/// has no rings, no channels and no link modes -- answers `EOPNOTSUPP`; a
/// card not there
/// `ENODEV`, its words and the offset of the attribute that named it said
/// (`ethnl_parse_header_dev_get`): after the netlink header, the generic
/// one and the header's nest, 24 bytes in.
#[test]
fn ethtool_s_refusals_say_why_and_where() {
    let generic = explaining(atomos_syscall::net::netlink::GENERIC);
    for command in [
        ethtool::rings_of(Device::Name("lo")),
        ethtool::channels_of(Device::Name("lo")),
        ethtool::link_modes_of(Device::Name("lo")),
    ] {
        let refused = ethtool(&generic, command.expect("written")).expect_err("not supported");
        assert_eq!(refused.errno(), Some(Errno::OPNOTSUPP.raw_os_error()));
    }
    let refused = ethtool(
        &generic,
        ethtool::features_of(Device::Name("atomos-none0")).expect("written"),
    )
    .expect_err("no such card");
    assert_eq!(refused.errno(), Some(Errno::NODEV.raw_os_error()));
    assert_eq!(
        explanation(&refused),
        &Explanation {
            message: Some("no device matches name".to_owned()),
            offset: Some(24),
            missing: None,
        }
    );
}

/// Verifies: REQ-NETLINK-25. Technique: partition. Oracle: specification.
/// `nfnetlink` answers no process without `CAP_NET_ADMIN` over the network
/// namespace, a read of the tables included: `EPERM`.
#[test]
fn nf_tables_refuses_its_tables_to_a_process_without_privilege() {
    let refused = asked(
        &explaining(atomos_syscall::net::netlink::NETFILTER),
        &mut Requests::default(),
        &Tables,
        DUMP,
        |_: NfTables| {},
    )
    .expect_err("no privilege");
    assert_eq!(refused.errno(), Some(Errno::PERM.raw_os_error()));
}

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_NETLINK_KERNEL_INSIDE";

/// Runs `inside` as root of a user and network namespace of its own, where
/// it may make links: the test `name` runs itself again there.
fn namespaced(name: &str, inside: fn()) {
    if std::env::var_os(INSIDE).is_some() {
        inside();
        return;
    }
    let out = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net"])
        .arg(std::env::current_exe().expect("the test's own binary"))
        // An oracle test is ignored: run inside as it was outside.
        .args([
            "--exact",
            name,
            "--include-ignored",
            "--nocapture",
            "--test-threads=1",
        ])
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

/// `program` of iproute2 with `arguments`, which has to succeed; what it
/// wrote.
fn ran(program: &str, arguments: &[&str]) -> String {
    let out = atomos_testkit::run::command(program)
        .args(arguments)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .unwrap_or_else(|error| {
            let said = atomos_error::said(&error);
            panic!("{program} is installed: {said}")
        });
    assert!(
        out.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Each line of `script`, run as `ip`'s arguments (`bridge`'s where it
/// begins with `bridge`).
fn made(script: &str) {
    for line in script
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.split_first() {
            Some((&"bridge", rest)) => ran("bridge", rest),
            _ => ran("ip", &words),
        };
    }
}

/// What `program -json` says to `arguments`.
fn json(program: &str, arguments: &[&str]) -> Vec<atomos_json::Value> {
    let mut asked = vec!["-json", "-details"];
    asked.extend(arguments);
    atomos_json::from_str(&ran(program, &asked)).expect("iproute2's JSON")
}

/// Every message of the route family's dump `message` answers.
fn dumped(message: &RouteNetlinkMessage) -> Vec<RouteNetlinkMessage> {
    let mut messages = Vec::new();
    let heard = asked(&route(), &mut Requests::default(), message, DUMP, |said| {
        messages.push(said);
    })
    .expect("the dump");
    assert_eq!(heard, Heard::Dumped);
    messages
}

/// The links, addresses, routes, rules and neighbours a namespace of the
/// test's own is given: a bridge filtering by VLAN with a port whose flags
/// and VLANs are set, a bond of every mode, one with a member, a VLAN
/// device, a macvlan link of every mode -- `passthru` alone on its lower
/// link, as the kernel asks --, a wire pair, addresses of both
/// families, a route of a table of its own, a rule by a mark and one by a
/// source, and a neighbour set by hand.
const MADE: &str = "
    link set lo up
    link add d0 type dummy
    link add br0 type bridge vlan_filtering 1
    link set d0 master br0
    link set d0 type bridge_slave learning off isolated on
    link add bond0 type bond mode active-backup miimon 100
    link add d1 type dummy
    link set d1 master bond0
    link add bond1 type bond mode balance-rr
    link add bond2 type bond mode balance-xor
    link add bond3 type bond mode broadcast
    link add bond4 type bond mode 802.3ad
    link add bond5 type bond mode balance-tlb
    link add bond6 type bond mode balance-alb
    link add d2 type dummy
    link add link d2 name d2.5 type vlan id 5
    link add link d2 name mv0 type macvlan mode bridge
    link add link d2 name mv1 type macvlan mode private
    link add link d2 name mv2 type macvlan mode vepa
    link add d3 type dummy
    link add link d3 name mv3 type macvlan mode passthru
    link add v0 type veth peer name v0p
    link set d0 up
    link set br0 up
    link set d2 up
    link set v0 up
    address add 192.0.2.1/24 dev d2 proto 167
    address add 2001:db8::1/64 dev d2 nodad
    route add 198.51.100.0/24 via 192.0.2.254 dev d2 metric 50 proto static table 100
    route add 2001:db8:1::/48 via 2001:db8::fe dev d2 metric 70 table 100
    rule add fwmark 0x10 table 100 priority 1001 protocol 167
    rule add from 10.0.0.0/8 table 100 priority 1002
    -6 rule add fwmark 0x20 table 100 priority 1003
    neighbour add 192.0.2.7 lladdr 02:00:00:00:00:07 dev d2 nud permanent
    bridge vlan add vid 10-12 dev d0
    bridge vlan add vid 7 dev d0 pvid untagged
";

/// A route's prefix as `ip` writes it: `default`, or an address with its
/// length, or without one where it is the family's whole.
fn prefix_of(said: &str, six: bool) -> atomos_ip_address::Prefix {
    match said {
        "default" if six => "::/0".parse().expect("a prefix"),
        "default" => "0.0.0.0/0".parse().expect("a prefix"),
        said if said.contains('/') => said.parse().expect("a prefix"),
        said => format!("{said}/{}", if six { 128 } else { 32 })
            .parse()
            .expect("a prefix"),
    }
}

/// A table as `ip` writes it: by its name, or its number.
fn table_of(said: Option<&str>) -> u32 {
    match said {
        None | Some("main") => 254,
        Some("local") => 255,
        Some("default") => 253,
        Some(number) => number.parse().expect("a table's number"),
    }
}

/// Every link of the namespace, as `atomos-netlink` reads it.
fn links() -> Vec<KernelLink> {
    dumped(&RouteNetlinkMessage::GetLink(LinkMessage::default()))
        .iter()
        .filter_map(route::link_in)
        .collect()
}

/// The index of the link named `name`.
fn index_of(links: &[KernelLink], name: &str) -> Option<u32> {
    links
        .iter()
        .find(|link| link.name == name)
        .map(|link| link.index)
}

/// A bond's mode as `ip` names it; the broadcast mode is none the plan has.
fn bond_mode_of(said: Option<&str>) -> Option<BondMode> {
    match said.expect("a bond's mode") {
        "802.3ad" => Some(BondMode::Lacp),
        "active-backup" => Some(BondMode::ActiveBackup),
        "balance-rr" => Some(BondMode::BalanceRr),
        "balance-xor" => Some(BondMode::BalanceXor),
        "balance-tlb" => Some(BondMode::BalanceTlb),
        "balance-alb" => Some(BondMode::BalanceAlb),
        "broadcast" => None,
        other => panic!("a bond mode: {other}"),
    }
}

/// A macvlan link's mode as `ip` names it; `passthru` is none the plan has.
fn macvlan_mode_of(said: Option<&str>) -> Option<MacvlanMode> {
    match said.expect("a macvlan link's mode") {
        "private" => Some(MacvlanMode::Private),
        "vepa" => Some(MacvlanMode::Vepa),
        "bridge" => Some(MacvlanMode::Bridge),
        "passthru" => None,
        other => panic!("a macvlan mode: {other}"),
    }
}

/// Each link of `links` against what `ip -json -details link show` says of
/// it: its index, flags, operational state, master, kind and its kind's
/// data, lower link and a bridge port's flags.
fn links_compared(links: &[KernelLink]) {
    let shown = json("ip", &["link", "show"]);
    assert_eq!(links.len(), shown.len());
    for said in &shown {
        let name = said["ifname"].as_str().expect("a name");
        let link = links.iter().find(|link| link.name == name).expect(name);
        assert_eq!(
            Some(u64::from(link.index)),
            said["ifindex"].as_u64(),
            "{name}"
        );
        let flags: Vec<&str> = said["flags"]
            .as_array()
            .expect("flags")
            .iter()
            .filter_map(|flag| flag.as_str())
            .collect();
        assert_eq!(link.up, flags.contains(&"UP"), "{name}");
        assert_eq!(link.carrier, flags.contains(&"LOWER_UP"), "{name}");
        let state = match link.state {
            OperationalState::Unknown => "UNKNOWN",
            OperationalState::Down => "DOWN",
            OperationalState::Up => "UP",
            OperationalState::LowerLayerDown => "LOWERLAYERDOWN",
            other => panic!("{name}: {other:?}"),
        };
        assert_eq!(said["operstate"].as_str(), Some(state), "{name}");
        let named = |key: &str| said[key].as_str().and_then(|name| index_of(links, name));
        assert_eq!(link.master, named("master"), "{name}");
        let information = &said["linkinfo"];
        let data = &information["info_data"];
        let kind = match information["info_kind"].as_str() {
            None if flags.contains(&"LOOPBACK") => KernelKind::Loopback,
            None => KernelKind::Device,
            Some("bond") => KernelKind::Bond {
                mode: bond_mode_of(data["mode"].as_str()),
            },
            Some("bridge") => KernelKind::Bridge {
                vlan_filtering: data["vlan_filtering"].as_u64().map(|on| on != 0),
                link_local_learning: data["no_linklocal_learn"].as_u64().map(|off| off == 0),
            },
            Some("vlan") => KernelKind::Vlan {
                id: u16::try_from(data["id"].as_u64().expect("an id")).expect("a VLAN"),
            },
            Some("macvlan") => KernelKind::Macvlan {
                mode: macvlan_mode_of(data["mode"].as_str()),
            },
            Some("dummy") => KernelKind::Dummy,
            Some("veth") => KernelKind::Veth,
            Some(other) => KernelKind::Other(other.to_owned()),
        };
        assert_eq!(link.kind, kind, "{name}");
        if matches!(kind, KernelKind::Vlan { .. } | KernelKind::Macvlan { .. }) {
            assert_eq!(link.parent, named("link"), "{name}");
        }
        let port = &information["info_slave_data"];
        if information["info_slave_kind"].as_str() == Some("bridge") {
            let port_read = link.port.expect("a bridge's port");
            assert_eq!(port_read.learning, port["learning"].as_bool(), "{name}");
            assert_eq!(port_read.isolated, port["isolated"].as_bool(), "{name}");
            assert_eq!(port_read.unicast_flood, port["flood"].as_bool(), "{name}");
        } else {
            assert_eq!(link.port, None, "{name}");
        }
    }
}

/// Each link's addresses of both families, by its own end, against `ip
/// -json address show`.
fn addresses_compared(links: &[KernelLink]) {
    let read: BTreeSet<(u32, String)> =
        dumped(&RouteNetlinkMessage::GetAddress(AddressMessage::default()))
            .iter()
            .filter_map(|message| match message {
                RouteNetlinkMessage::NewAddress(message) => route::address(message),
                _ => None,
            })
            .map(|address| (address.link, address.local.to_string()))
            .collect();
    let said: BTreeSet<(u32, String)> = json("ip", &["address", "show"])
        .iter()
        .flat_map(|link| {
            let index =
                u32::try_from(link["ifindex"].as_u64().expect("an index")).expect("an index");
            link["addr_info"]
                .as_array()
                .expect("addresses")
                .iter()
                .map(move |address| {
                    (
                        index,
                        format!(
                            "{}/{}",
                            address["local"].as_str().expect("an address"),
                            address["prefixlen"].as_u64().expect("a length")
                        ),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(read, said);
    let d2 = index_of(links, "d2").expect("d2");
    assert!(read.contains(&(d2, "192.0.2.1/24".to_owned())));
}

/// A route's protocol (`rtm_protocol`) as `ip` names it, by iproute2's
/// `rt_protos`, or by its number.
fn protocol_of(said: Option<&str>) -> u8 {
    match said.expect("a protocol") {
        "redirect" => 1,
        "kernel" => 2,
        "boot" => 3,
        "static" => 4,
        number => number.parse().expect("a protocol's number"),
    }
}

/// A route's type (`rtm_type`) as `ip` names it.
fn route_type_of(said: Option<&str>) -> u8 {
    match said.expect("a type") {
        "unicast" => 1,
        "local" => 2,
        "broadcast" => 3,
        "anycast" => 4,
        "multicast" => 5,
        "blackhole" => 6,
        "unreachable" => 7,
        "prohibit" => 8,
        "throw" => 9,
        other => panic!("a route type: {other}"),
    }
}

/// The routes of every table and type, of both families, against `ip
/// -json route show table all`: each by its table, destination, gateway,
/// link, metric, protocol and type.
fn routes_compared(links: &[KernelLink]) {
    let read: BTreeSet<_> = dumped(&RouteNetlinkMessage::GetRoute(RouteMessage::default()))
        .iter()
        .filter_map(|message| match message {
            RouteNetlinkMessage::NewRoute(message) => route::route(message),
            _ => None,
        })
        .map(|route| {
            (
                route.table,
                route.destination,
                route.gateway,
                route.link,
                route.metric,
                route.protocol,
                route.kind,
            )
        })
        .collect();
    let mut said = BTreeSet::new();
    for (six, family) in [(false, "-4"), (true, "-6")] {
        for shown in json("ip", &[family, "route", "show", "table", "all"]) {
            said.insert((
                table_of(shown["table"].as_str()),
                prefix_of(shown["dst"].as_str().expect("a destination"), six),
                shown["gateway"]
                    .as_str()
                    .map(|gateway| gateway.parse().expect("an address")),
                shown["dev"].as_str().and_then(|name| index_of(links, name)),
                u32::try_from(shown["metric"].as_u64().unwrap_or_default()).expect("a metric"),
                protocol_of(shown["protocol"].as_str()),
                route_type_of(shown["type"].as_str()),
            ));
        }
    }
    assert_eq!(read, said);
}

/// The rules of both IP families, each by its priority, those of a table
/// by a mark with it, against `ip -json rule show`.
fn rules_compared() {
    let mut read = Vec::new();
    for message in dumped(&RouteNetlinkMessage::GetRule(RuleMessage::default())) {
        // The multicast routing families' rules (`RTNL_FAMILY_IPMR`,
        // `RTNL_FAMILY_IP6MR`) are none of `ip rule`'s, nor the reader's.
        if let RouteNetlinkMessage::NewRule(message) = message {
            read.extend(route::rule(&message));
        }
    }
    let mut said = Vec::new();
    for family in ["-4", "-6"] {
        said.extend(json("ip", &[family, "rule", "show"]));
    }
    assert_eq!(read.len(), said.len());
    for shown in &said {
        let priority =
            u32::try_from(shown["priority"].as_u64().expect("a priority")).expect("a priority");
        let selects_more = shown["src"].as_str() != Some("all");
        let found = read
            .iter()
            .find(|rule| match rule {
                ObservedRule::Marked(rule) => rule.priority == priority && !selects_more,
                ObservedRule::Wider(rule) => rule.priority == priority && selects_more,
            })
            .unwrap_or_else(|| panic!("{shown:?} in {read:?}"));
        if let ObservedRule::Marked(rule) = found {
            assert_eq!(rule.table, table_of(shown["table"].as_str()));
            assert_eq!(
                rule.mark,
                shown["fwmark"].as_str().map(|mark| {
                    u32::from_str_radix(mark.trim_start_matches("0x"), 16).expect("a mark")
                })
            );
        }
    }
}

/// The name `ip` gives a neighbour's state (`NUD_*`).
fn state_name(state: NeighbourState) -> String {
    match state {
        NeighbourState::None => "NONE".to_owned(),
        NeighbourState::Incomplete => "INCOMPLETE".to_owned(),
        NeighbourState::Reachable => "REACHABLE".to_owned(),
        NeighbourState::Stale => "STALE".to_owned(),
        NeighbourState::Delay => "DELAY".to_owned(),
        NeighbourState::Probe => "PROBE".to_owned(),
        NeighbourState::Failed => "FAILED".to_owned(),
        NeighbourState::NoArp => "NOARP".to_owned(),
        NeighbourState::Permanent => "PERMANENT".to_owned(),
        NeighbourState::Other(number) => format!("{number:#x}"),
    }
}

/// The neighbours with their link-layer addresses and states, of every
/// state -- the multicast groups' entries that need no resolution among
/// them, which `ip` lists only where asked for every state -- against `ip
/// -json neighbour show nud all`.
fn neighbours_compared(links: &[KernelLink]) {
    let read: BTreeSet<_> = dumped(&RouteNetlinkMessage::GetNeighbour(
        NeighbourMessage::default(),
    ))
    .iter()
    .filter_map(|message| match message {
        RouteNetlinkMessage::NewNeighbour(message) => route::neighbour(message),
        _ => None,
    })
    .map(|neighbour| {
        (
            neighbour.address,
            neighbour.link,
            neighbour.link_layer,
            state_name(neighbour.state),
        )
    })
    .collect();
    let said: BTreeSet<_> = json("ip", &["neighbour", "show", "nud", "all"])
        .iter()
        .map(|shown| {
            (
                shown["dst"]
                    .as_str()
                    .expect("an address")
                    .parse::<std::net::IpAddr>()
                    .expect("an address"),
                shown["dev"]
                    .as_str()
                    .and_then(|name| index_of(links, name))
                    .expect("a link"),
                shown["lladdr"].as_str().map(|address| {
                    address
                        .split(':')
                        .map(|byte| u8::from_str_radix(byte, 16).expect("a byte"))
                        .collect::<Vec<u8>>()
                }),
                shown["state"][0].as_str().expect("a state").to_owned(),
            )
        })
        .collect();
    assert_eq!(read, said);
    assert!(!read.is_empty());
}

/// Each bridge port's VLANs, and each bridge's own, as `atomos-netlink`
/// reads them and as `bridge -json vlan show` says them, by link index.
fn vlans_compared(links: &[KernelLink]) -> BTreeMap<u32, BTreeMap<u16, route::VlanMembership>> {
    let mut read = BTreeMap::new();
    for message in dumped(&route::bridge_vlans().expect("written")) {
        if let RouteNetlinkMessage::NewLink(message) = message
            && let Some(port) = route::port_vlans(&message).expect("well formed")
            && !port.vlans.is_empty()
        {
            read.insert(port.index, port.vlans);
        }
    }
    let mut said = BTreeMap::new();
    for port in
        atomos_json::from_str::<Vec<atomos_json::Value>>(&ran("bridge", &["-json", "vlan", "show"]))
            .expect("bridge's JSON")
    {
        let index = index_of(links, port["ifname"].as_str().expect("a name")).expect("a link");
        let mut vlans = BTreeMap::new();
        for vlan in port["vlans"].as_array().expect("VLANs") {
            let first = vlan["vlan"].as_u64().expect("a VLAN");
            let last = vlan["vlanEnd"].as_u64().unwrap_or(first);
            let flags: Vec<&str> = vlan["flags"].as_array().map_or_else(Vec::new, |flags| {
                flags.iter().filter_map(|flag| flag.as_str()).collect()
            });
            for vid in first..=last {
                vlans.insert(
                    u16::try_from(vid).expect("a VLAN"),
                    route::VlanMembership {
                        pvid: flags.contains(&"PVID"),
                        untagged: flags.contains(&"Egress Untagged"),
                    },
                );
            }
        }
        said.insert(index, vlans);
    }
    assert_eq!(read, said);
    read
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-6, REQ-NETLINK-26. Technique: differential. Oracle: reference.
/// The kernel's links, addresses, routes, rules, neighbours and bridge
/// VLANs, as `atomos-netlink` reads them, are what iproute2 -- `ip -json`
/// and `bridge -json`, which the kernel's own maintainers keep beside it --
/// shows of the same namespace: each link's index, name, kind and its
/// kind's data -- a bond's and a macvlan link's every mode --, master,
/// lower link, flags and operational state, a bridge port's flags; each
/// address, route, rule and neighbour; each port's VLANs.
#[test]
#[ignore = "an oracle: needs ip, /usr/sbin/bridge and unshare, and the mechanism stage runs it"]
fn the_kernel_s_network_reads_as_iproute2_shows() {
    namespaced("the_kernel_s_network_reads_as_iproute2_shows", || {
        made(MADE);
        let links = links();
        links_compared(&links);
        assert!(links.len() >= 20, "{links:?}");
        addresses_compared(&links);
        routes_compared(&links);
        rules_compared();
        neighbours_compared(&links);
        let vlans = vlans_compared(&links);
        let port = index_of(&links, "d0").expect("d0");
        assert_eq!(vlans[&port].len(), 5, "1, 7 and 10 to 12");
    });
}

/// Asks the kernel for `message`, which it acknowledges.
fn acknowledged(message: &RouteNetlinkMessage, flags: u16) {
    let heard = asked(
        &route(),
        &mut Requests::default(),
        message,
        flags | ACKNOWLEDGE,
        |_: RouteNetlinkMessage| {},
    )
    .expect("done");
    assert_eq!(heard, Heard::Acknowledged);
}

/// Makes the link `name` of `kind` on the link `parent`, if any, its
/// kind's data what `data` writes.
fn make(name: &str, kind: &str, parent: Option<u32>, data: impl FnOnce(&mut Writer)) {
    let mut writer = Writer::new();
    writer.string(link_attribute::NAME, name);
    if let Some(parent) = parent {
        writer.u32(link_attribute::LINK, parent);
    }
    writer.nest(link_attribute::INFORMATION, |information| {
        information.string(link_information::KIND, kind);
        information.nest(link_information::DATA, data);
    });
    let message = LinkMessage {
        attributes: writer.bytes().expect("written").into_vec(),
        ..LinkMessage::default()
    };
    acknowledged(&RouteNetlinkMessage::NewLink(message), CREATE | EXCLUSIVE);
}

/// What `ip -json -details link show` says of the link `name`.
fn shown(name: &str) -> atomos_json::Value {
    json("ip", &["link", "show", "dev", name])
        .pop()
        .expect("the link")
}

/// Verifies: REQ-NETLINK-31. Technique: differential. Oracle: reference.
/// The numbers in no crate atomos links (linux-raw-sys, libc) -- the fast
/// LACP rate, which no userspace header of the kernel's names either; a
/// VLAN device's reordered headers (`VLAN_FLAG_REORDER_HDR`,
/// `linux/if_vlan.h`), a wire pair's peer (`VETH_INFO_PEER`,
/// `linux/veth.h`) and a bridge's own VLANs (`BRIDGE_FLAGS_SELF`,
/// `linux/if_bridge.h`) -- written in `atomos-netlink`'s own
/// messages make what iproute2 shows the kernel made: a bond of LACP sending
/// every second, a VLAN device with headers reordered and one without, a
/// wire pair of the peer named, and the VLAN of the bridge itself and the
/// one of its port.
#[test]
#[ignore = "an oracle: needs ip, /usr/sbin/bridge and unshare, and the mechanism stage runs it"]
fn the_kernel_s_network_is_made_as_the_messages_ask_as_iproute2_shows() {
    namespaced(
        "the_kernel_s_network_is_made_as_the_messages_ask_as_iproute2_shows",
        || {
            make("lacp0", "bond", None, |data| {
                data.u8(bond::MODE, bond::LACP)
                    .u8(bond::LACP_RATE, bond::LACP_FAST);
            });
            let bond = &shown("lacp0")["linkinfo"]["info_data"];
            assert_eq!(bond["mode"].as_str(), Some("802.3ad"));
            assert_eq!(bond["ad_lacp_rate"].as_str(), Some("fast"));

            made("link add d0 type dummy");
            let d0 = index_of(&links(), "d0");
            for (name, id, reordered) in [("d0.8", 8, true), ("d0.9", 9, false)] {
                make(name, "vlan", d0, |data| {
                    let set = if reordered { vlan::REORDER_HEADER } else { 0 };
                    let mut flags = set.to_ne_bytes().to_vec();
                    flags.extend_from_slice(&vlan::REORDER_HEADER.to_ne_bytes());
                    data.u16(vlan::ID, id).put(vlan::FLAGS, &flags);
                });
                let device = &shown(name)["linkinfo"]["info_data"];
                let flags: Vec<&str> = device["flags"].as_array().map_or_else(Vec::new, |flags| {
                    flags.iter().filter_map(|flag| flag.as_str()).collect()
                });
                assert_eq!(flags.contains(&"REORDER_HDR"), reordered, "{name}");
                assert_eq!(device["id"].as_u64(), Some(u64::from(id)), "{name}");
            }

            make("w0", "veth", None, |data| {
                let mut peer = Writer::new();
                peer.string(link_attribute::NAME, "w0p");
                let mut bytes = atomos_netlink::Buffer::new();
                LinkMessage {
                    attributes: peer.bytes().expect("written").into_vec(),
                    ..LinkMessage::default()
                }
                .write(&mut bytes);
                data.put(veth::PEER, &bytes);
            });
            let peer = shown("w0p");
            assert_eq!(peer["linkinfo"]["info_kind"].as_str(), Some("veth"));
            assert_eq!(peer["link"].as_str(), Some("w0"));

            made(
                "
                link add br0 type bridge vlan_filtering 1
                link set d0 master br0
                ",
            );
            let links = links();
            let bridge = index_of(&links, "br0").expect("br0");
            let port = index_of(&links, "d0").expect("d0");
            let membership = route::VlanMembership {
                pvid: false,
                untagged: false,
            };
            acknowledged(
                &route::add_vlans(bridge, &BTreeMap::from([(30, membership)]), true)
                    .expect("written"),
                0,
            );
            acknowledged(
                &route::add_vlans(port, &BTreeMap::from([(31, membership)]), false)
                    .expect("written"),
                0,
            );
            let vlans = vlans_compared(&links);
            assert!(vlans[&bridge].contains_key(&30), "{vlans:?}");
            assert!(!vlans[&port].contains_key(&30), "{vlans:?}");
            assert!(vlans[&port].contains_key(&31), "{vlans:?}");
            assert!(!vlans[&bridge].contains_key(&31), "{vlans:?}");
            acknowledged(
                &route::remove_vlans(bridge, &BTreeSet::from([30]), true).expect("written"),
                0,
            );
            assert!(!vlans_compared(&links)[&bridge].contains_key(&30));
        },
    );
}

/// The sockets of `transport` and `family` in `states` the kernel's
/// diagnostics list: each one's address, port and inode.
fn inet_diagnosed(
    family: diagnostics::Family,
    transport: Transport,
    states: u32,
) -> BTreeSet<(std::net::SocketAddr, u32)> {
    let request = Diagnostics::InetRequest(diagnostics::InetRequest {
        transport,
        states,
        ends: family.any(0),
    });
    let mut found = BTreeSet::new();
    let heard = asked(
        &socket(atomos_syscall::net::netlink::SOCK_DIAG),
        &mut Requests::default(),
        &request,
        DUMP,
        |said: Diagnostics| {
            if let Diagnostics::InetResponse(response) = said {
                let socket = diagnostics::inet(&response);
                found.insert((socket.local, socket.inode));
            }
        },
    )
    .expect("the sockets");
    assert_eq!(heard, Heard::Dumped);
    found
}

/// What `ss` lists for `arguments` (`-H`, `-n` and `-e` beside): each
/// socket's local address and port, and its inode.
fn listed(arguments: &[&str]) -> BTreeSet<(std::net::SocketAddr, u32)> {
    let mut asked = vec!["-H", "-n", "-e"];
    asked.extend(arguments);
    ran("ss", &asked)
        .lines()
        .map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            let local = words[3].replace(['[', ']'], "");
            let (address, port) = local.rsplit_once(':').expect("an address and a port");
            let inode = words
                .iter()
                .find_map(|word| word.strip_prefix("ino:"))
                .expect("an inode");
            (
                std::net::SocketAddr::new(
                    address.parse().expect("an address"),
                    port.parse().expect("a port"),
                ),
                inode.parse().expect("an inode"),
            )
        })
        .collect()
}

/// Verifies: REQ-NETLINK-31, REQ-NETLINK-8. Technique: differential. Oracle: reference.
/// The listening TCP sockets and the bound UDP sockets of a namespace of
/// the test's own, of both families, as the sockets' diagnostics read
/// them, are what iproute2's `ss` lists: each by its address, port and
/// inode.
#[test]
#[ignore = "an oracle: needs ip, ss and unshare, and the mechanism stage runs it"]
fn the_kernel_s_sockets_read_as_iproute2_shows() {
    namespaced("the_kernel_s_sockets_read_as_iproute2_shows", || {
        made("link set lo up");
        let held: Vec<std::net::TcpListener> = ["127.0.0.1:0", "[::1]:0", "127.0.0.1:0"]
            .into_iter()
            .map(|address| std::net::TcpListener::bind(address).expect("bound"))
            .collect();
        let datagrams: Vec<std::net::UdpSocket> = ["127.0.0.1:0", "[::1]:0"]
            .into_iter()
            .map(|address| std::net::UdpSocket::bind(address).expect("bound"))
            .collect();
        let listening = 1 << diagnostics::LISTEN;
        let unconnected = 1 << diagnostics::CLOSE;
        for (family, said) in [
            (diagnostics::Family::V4, "-4"),
            (diagnostics::Family::V6, "-6"),
        ] {
            assert_eq!(
                inet_diagnosed(family, Transport::Tcp, listening),
                listed(&["-t", "-l", said])
            );
            assert_eq!(
                inet_diagnosed(family, Transport::Udp, unconnected),
                listed(&["-u", "-a", said])
            );
        }
        assert_eq!(
            inet_diagnosed(diagnostics::Family::V4, Transport::Tcp, listening).len(),
            2
        );
        drop((held, datagrams));
    });
}

/// The sockets one dump of the sockets' diagnostics lists, asked on a
/// socket of that family and read to the dump's end.
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn diagnosed(asked: atomos_netlink::diagnostics::Asked) -> Vec<KernelSocket> {
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::SOCK_DIAG,
        Waiting::Returns,
    )
    .expect("a socket of the sockets' diagnostics");
    atomos_syscall::net::bind(&socket, &SocketAddrNetlink::new(0, 0)).expect("bound");
    let request = Requests::default().framed(&asked.request(), DUMP);
    atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
        .expect("sent");
    let mut answer = request.answer();
    let mut buffer = vec![0; 64 * 1024];
    let mut found = Vec::new();
    loop {
        let size = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        let heard = answer
            .read(&buffer[..size], |message: Diagnostics| {
                found.extend(asked.socket(&message));
            })
            .unwrap_or_else(|refused| panic!("{asked:?}: {}", atomos_error::said(&refused)));
        if heard == Heard::Dumped {
            return found;
        }
    }
}

/// The inode of the socket `descriptor` holds, as its link in
/// `/proc/self/fd` names it: `socket:[<inode>]`.
fn inode_of(descriptor: &impl AsRawFd) -> u32 {
    let link = std::fs::read_link(format!("/proc/self/fd/{}", descriptor.as_raw_fd()))
        .expect("the descriptor's link");
    link.to_str()
        .and_then(|link| link.strip_prefix("socket:["))
        .and_then(|link| link.strip_suffix(']'))
        .and_then(|inode| inode.parse().ok())
        .unwrap_or_else(|| panic!("no socket's link: {}", link.display()))
}

/// Verifies: REQ-NETLINK-10. Technique: scenario. Oracle: observation.
/// Every dump of the namespace is answered to its end, and among what the
/// kernel lists are this process's own: a TCP listener in `LISTEN`, a
/// UDP socket bound and not connected (`TCP_CLOSE`), each by its inode
/// and made in one control group, and a Unix listener at an abstract name,
/// of this process's user.
#[test]
fn the_kernel_lists_this_process_s_listener_datagram_socket_and_unix_name() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let datagram = UdpSocket::bind("127.0.0.1:0").expect("a datagram socket");
    let name = format!("atomos-netlink-{}", std::process::id());
    let unix = UnixListener::bind_addr(
        &std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).expect("a name"),
    )
    .expect("a Unix listener");
    let uid = std::fs::metadata("/proc/self").expect("this process").uid();

    let mut every = Vec::new();
    for asked in Asked::EVERY {
        every.extend(diagnosed(asked));
    }
    let inet = |inode: u32| {
        every.iter().find_map(|socket| match socket {
            KernelSocket::Inet(transport, socket) if socket.inode == inode => {
                Some((*transport, socket.clone()))
            }
            _ => None,
        })
    };
    let (transport, tcp) = inet(inode_of(&listener)).expect("the listener listed");
    assert_eq!(transport, Transport::Tcp);
    assert_eq!(tcp.local, listener.local_addr().expect("bound"));
    assert_eq!(
        (tcp.state, tcp.device, tcp.uid),
        (diagnostics::LISTEN, 0, uid)
    );
    let (transport, udp) = inet(inode_of(&datagram)).expect("the datagram socket listed");
    assert_eq!(transport, Transport::Udp);
    assert_eq!(udp.local, datagram.local_addr().expect("bound"));
    assert_eq!(udp.state, diagnostics::CLOSE);
    assert!(tcp.cgroup.is_some(), "the control group said: {tcp:?}");
    assert_eq!(tcp.cgroup, udp.cgroup, "one process's sockets, one group");

    let unix = every
        .iter()
        .find_map(|socket| match socket {
            KernelSocket::Unix(socket) if socket.inode == inode_of(&unix) => Some(socket.clone()),
            _ => None,
        })
        .expect("the Unix listener listed");
    assert_eq!(unix.name, Some(UnixName::Abstract(name.into_bytes())));
    assert_eq!(
        (unix.kind, unix.state, unix.uid),
        (1, diagnostics::LISTEN, Some(uid))
    );
}

/// Verifies: REQ-NET-845 (attack-r7-1 item 6, the lookup its claims
/// ask). Technique: scenario, the kernel as oracle. A route lookup framed
/// here is answered by the route that matched -- the loopback's address
/// by the local table's route on `lo` -- and one
/// asked of a link no namespace has is refused with the kernel's errno;
/// each answer, with its question, is the lookup fuzzer's seed, written
/// where the run blesses and read back as what it stands for otherwise.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "its test asks the kernel over netlink, the crate's own family (ci/raw-datagram-senders.tsv)"
)]
fn a_lookup_is_answered_by_the_route_that_matched_or_refused() {
    use std::net::{IpAddr, Ipv4Addr};

    use atomos_netlink::route::{Lookup, lookup_message};

    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let corpus = format!(
        "{}/../../fuzz/corpus/read_route_lookup",
        env!("CARGO_MANIFEST_DIR")
    );
    for (seed, lookup) in [
        (
            "matched.bin",
            Lookup {
                destination: loopback,
                arriving: None,
                mark: Some(7),
            },
        ),
        (
            "refused.bin",
            Lookup {
                destination: loopback,
                arriving: Some((u32::MAX - 1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)))),
                mark: None,
            },
        ),
    ] {
        // The question as the fuzzer reads it: the destination, whether it
        // arrives and is marked, the link, the source and the mark.
        let mut question = Vec::new();
        question.extend(Ipv4Addr::LOCALHOST.octets());
        question.push(u8::from(lookup.arriving.is_some()) | (u8::from(lookup.mark.is_some()) << 1));
        let (link, source) = lookup
            .arriving
            .unwrap_or((0, IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        question.extend(link.to_ne_bytes());
        let IpAddr::V4(source) = source else {
            panic!("an IPv4 source");
        };
        question.extend(source.octets());
        question.extend(lookup.mark.unwrap_or(0).to_ne_bytes());
        let socket = route();
        let asking = RouteNetlinkMessage::GetRoute(lookup_message(&lookup).expect("written"));
        let request = Requests::default().framed(&asking, ACKNOWLEDGE);
        atomos_syscall::net::sendto(&socket, request.bytes(), &SocketAddrNetlink::new(0, 0))
            .expect("sent");
        let mut buffer = vec![0; 64 * 1024];
        let size = atomos_syscall::net::recv(&socket, &mut buffer, RecvFlags::empty())
            .expect("the kernel's answer, queued before this receive")
            .length;
        let datagram = &buffer[..size];
        // What an answer says, read as the first request of a socket's,
        // which the seed's answer is: the kernel's refusal, or the route
        // that matched -- for the loopback's address, the local table's
        // route of type local, said of `main` where the namespace has no
        // rule of its own, as the kernel then keeps the two tables merged.
        let said = |answered: &[u8]| -> String {
            let mut answer = Requests::default().framed(&asking, ACKNOWLEDGE).answer();
            let mut routes = Vec::new();
            let read = answer.read(answered, |message: RouteNetlinkMessage| {
                if let RouteNetlinkMessage::NewRoute(message) = message {
                    routes.extend(atomos_netlink::route::route(&message));
                }
            });
            match (read, routes.as_slice()) {
                (Err(refused), _) => format!("refused, errno {:?}", refused.errno()),
                (Ok(Heard::Continues), [route])
                    if route.destination.address() == loopback
                        && route.kind == 2
                        && matches!(route.table, 254 | 255) =>
                {
                    "the local route of the loopback's address".to_owned()
                }
                (heard, routes) => format!("{heard:?}: {routes:?}"),
            }
        };
        let answered = said(datagram);
        assert_eq!(
            answered,
            if lookup.arriving.is_some() {
                format!("refused, errno {:?}", Some(Errno::NODEV.raw_os_error()))
            } else {
                "the local route of the loopback's address".to_owned()
            },
            "{seed}"
        );
        // The seed: the question and the answer, held as what they say --
        // the answer's sequence number and port are the socket's own.
        atomos_testkit::golden::held_by(
            format!("{corpus}/{seed}"),
            [question.as_slice(), datagram].concat(),
            |kept| {
                let (asked, kept) = kept.split_at_checked(question.len())?;
                let kept = said(kept);
                Some(if asked == question.as_slice() && kept == answered {
                    atomos_testkit::golden::Judged::Alike(format!("{seed}: {answered}"))
                } else {
                    atomos_testkit::golden::Judged::Differs(format!(
                        "{seed}: the seed says {kept}, the kernel {answered}"
                    ))
                })
            },
        );
    }
}
