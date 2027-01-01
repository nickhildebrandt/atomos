// SPDX-License-Identifier: Apache-2.0

//! What the reconciler's tests share: a kernel of their own ([`Fake`]),
//! deterministic, that holds what it is written and refuses what the
//! kernel refuses, and the plan of a gateway ([`gateway`]); and a
//! `wpa_supplicant` of their own on a bus of their own ([`supplicant`]).
//!
//! The fake answers as the namespace tests (`tests/kernel.rs`) found the
//! kernel to: a link of a name taken is refused (`EEXIST`), a card up is
//! refused a bond (`EPERM`), a route by a link that is down too
//! (`ENETDOWN`), an IPv4 address brings its network's route with it
//! (protocol `kernel`) and the last one taken away every IPv4 route by its
//! link, an IPv6 route asked with no metric has 1024, a
//! link is made not promoting secondary addresses, and a route replaced is
//! never gone in between.

#![expect(
    dead_code,
    reason = "each test target uses its own part of what is shared"
)]

pub(crate) mod persons;
pub(crate) mod supplicant;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_ip_address::{Family, Prefix};
use atomos_journal::entry::Entry;
use atomos_journal::notify::Told;
use atomos_journal::{Journal, Recording};
use atomos_json::{Map, Value};
use atomos_monotonic::{Moved, Now as _};
use atomos_netlink::ethtool::{Bit, Bitset, Card as EthtoolCard, Features};
use atomos_netlink::route::{
    BridgePort, Congestion, InetConfiguration, InetSetting, KernelAddress, KernelKind, KernelLink,
    KernelRoute, Observed, ObservedRule, OperationalState, PortVlans, UNICAST, VlanMembership,
};
use atomos_network_manager::control::INTERFACE;
use atomos_network_manager::engine::slot::Slot;
use atomos_network_manager::hosting::{Engines, Host, secret};
use atomos_network_manager::intended::Offload;
use atomos_network_manager::intended::{Card, Facts, Intended, Lease, intended};
use atomos_network_manager::kernel::{Action, Devices, Kernel, MAIN, Made};
use atomos_network_manager::model::{Kind, Model};
use atomos_network_manager::netlink::devices::DeviceFamilies;
use atomos_network_manager::netlink::netfilter::protection;
use atomos_network_manager::netlink::{DEVICES, Error, Rtnetlink, Socket, Waited};
use atomos_network_manager::profile::Profile;
use atomos_network_manager::profile::layer::Layer;
use atomos_network_manager::profile::store::Profiles;
use atomos_network_manager::program::{FIELDS, Keeper, Surroundings, Waiting, run};
use atomos_network_manager::reconciler::Reconciler;
use atomos_network_manager::resolver::{self, Resolver};
use atomos_network_manager::scope::{ANYONE, Scope, Scopes};
use atomos_network_manager::server::{Asked, Asking, Server};
use atomos_network_manager::transaction::{Layers, Transactions};
use atomos_network_manager::wifi::rfkill;
use atomos_network_plan::{
    Address, Addressing, BondMode, InterfaceName, Link, LinkKind, MacvlanMode, Network,
    OrderedPlan, Place, Plan, Route, Rule, SecretReference, VlanId, Vlans, WayOut, read,
};
use atomos_secret::Key;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_testkit::timeout::Timeout;
use atomos_unbound_control::command::Command;
use atomos_unbound_control::reply::Reply;
use atomos_user_database::multiplexer::{Multiplexer, Records};
use atomos_varlink::client::Client;
use atomos_varlink::message::Call;

/// The protocol number the kernel's own routes carry (`RTPROT_KERNEL`).
pub(crate) const KERNEL: u8 = 2;

/// Set where a test runs inside its namespace.
const INSIDE: &str = "ATOMOS_NETWORK_MANAGER_KERNEL_INSIDE";

/// Runs `inside` as root of a user and network namespace of its own: the
/// test `name` runs itself again there.
pub(crate) fn namespaced(name: &str, inside: fn()) {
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

/// `program` -- of the machine's own directories -- with `arguments`, which
/// has to succeed; what it wrote.
pub(crate) fn ran(program: &str, arguments: &[&str]) -> String {
    let out = atomos_testkit::run::command(program)
        .args(arguments)
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .output()
        .unwrap_or_else(|error| panic!("{program} is installed: {}", atomos_error::said(&error)));
    assert!(
        out.status.success(),
        "{program} {arguments:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// `ip` with `arguments`, which has to succeed; what it wrote.
pub(crate) fn ip(arguments: &[&str]) -> String {
    ran("ip", arguments)
}

/// What `bridge -json vlan show dev <name>` says of a link's VLANs, each by
/// id, ranges said as each of their VLANs.
pub(crate) fn bridge_says(name: &str) -> BTreeMap<u16, VlanMembership> {
    let said: Vec<Value> =
        atomos_json::from_str(&ran("bridge", &["-json", "vlan", "show", "dev", name]))
            .expect("bridge's JSON");
    let mut vlans = BTreeMap::new();
    for entry in said
        .iter()
        .flat_map(|link| link["vlans"].as_array().cloned().unwrap_or_default())
    {
        let first = u16::try_from(entry["vlan"].as_u64().expect("a VLAN")).expect("an id");
        let last = entry["vlanEnd"]
            .as_u64()
            .map_or(first, |last| u16::try_from(last).expect("an id"));
        let flags: Vec<&str> = entry["flags"].as_array().map_or_else(Vec::new, |flags| {
            flags.iter().filter_map(Value::as_str).collect()
        });
        let membership = VlanMembership {
            pvid: flags.contains(&"PVID"),
            untagged: flags.contains(&"Egress Untagged"),
        };
        vlans.extend((first..=last).map(|vid| (vid, membership)));
    }
    vlans
}

/// What `ip -json` says to `arguments`.
pub(crate) fn shown(arguments: &[&str]) -> Vec<Value> {
    let mut asked = vec!["-json", "-details"];
    asked.extend(arguments);
    atomos_json::from_str(&ip(&asked)).expect("ip's JSON")
}

/// A message of `nfnetlink`'s, as the batch the firewall's ruleset is loaded
/// in frames it: its type -- the subsystem above the message --, then
/// `struct nfgenmsg` (the family, version 0, the resource id in network
/// byte order), then its attributes.
#[derive(Debug, Clone)]
struct Batched {
    kind: u16,
    family: u8,
    resource: u16,
    attributes: Vec<u8>,
}

impl atomos_netlink::Payload for Batched {
    fn message_type(&self) -> u16 {
        self.kind
    }

    fn write(&self, bytes: &mut atomos_netlink::Buffer) {
        bytes.extend_from_slice(&[self.family, 0]);
        bytes.extend_from_slice(&self.resource.to_be_bytes());
        bytes.extend_from_slice(&self.attributes);
    }
}

/// The firewall's policy table loaded in the test's network namespace as
/// its ruleset declares it, empty: `table inet atomos`.
pub(crate) fn policy_table() {
    // NFPROTO_INET.
    table(1, "atomos", false);
}

/// Where a test's kernel finds no radio switches: a name nothing makes in
/// the test's own directory of scratch files.
pub(crate) fn no_switches() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-rfkill")
}

/// The kernel of the test's network namespace, as the service writes it:
/// made by the proof that the firewall's policy table is loaded, which it
/// loads first; with no radio switches of the machine's.
pub(crate) fn guarded_kernel() -> Rtnetlink {
    policy_table();
    Rtnetlink::new(
        Socket::requests().expect("route netlink"),
        protection().expect("the policy table, just loaded"),
        std::path::Path::new(DEVICES),
        DeviceFamilies::new(&no_switches()).expect("the generic families"),
    )
}

/// An empty table of the family numbered `family` (`NFPROTO_*`) named
/// `named`, dormant (`NFT_TABLE_F_DORMANT`) where `dormant`, made in the
/// test's network namespace in one batch of `nf_tables`
/// (`NFNL_MSG_BATCH_BEGIN`, `NFT_MSG_NEWTABLE`, `NFNL_MSG_BATCH_END`), as
/// `nft` loads a ruleset, and acknowledged. The kernel answers a batch
/// within the send that hands it over, so nothing is waited for.
#[expect(
    clippy::disallowed_methods,
    reason = "its tests load a table into nftables as nft does, a netlink batch (ci/raw-datagram-senders.tsv)"
)]
pub(crate) fn table(family: u8, named: &str, dormant: bool) {
    use atomos_netlink::{Heard, Requests, flags};
    const SUBSYSTEM: u16 = 10;
    let socket = atomos_syscall::net::netlink::socket(
        atomos_syscall::net::netlink::NETFILTER,
        atomos_syscall::net::Waiting::Returns,
    )
    .expect("an nf_tables socket");
    let kernel = atomos_syscall::net::netlink::SocketAddrNetlink::new(0, 0);
    let mut requests = Requests::default();
    // NFTA_TABLE_NAME, and NFTA_TABLE_FLAGS in network byte order.
    let mut said = atomos_netlink::attributes::Writer::new();
    said.string(1, named);
    if dormant {
        said.u32_network(2, 1);
    }
    let batch = |kind| Batched {
        kind,
        family: 0,
        resource: SUBSYSTEM,
        attributes: Vec::new(),
    };
    let begin = requests.framed(&batch(0x10), 0);
    let table = requests.framed(
        &Batched {
            kind: SUBSYSTEM << 8,
            family,
            resource: 0,
            attributes: said.bytes().expect("written").into_vec(),
        },
        flags::CREATE | flags::ACKNOWLEDGE,
    );
    let end = requests.framed(&batch(0x11), 0);
    let datagram = [begin.bytes(), table.bytes(), end.bytes()].concat();
    atomos_syscall::net::sendto(&socket, &datagram, &kernel).expect("sent");
    let mut answer = table.answer();
    let mut buffer = vec![0; 4096];
    loop {
        let (size, _) = atomos_syscall::net::recv(
            &socket,
            &mut buffer,
            atomos_syscall::net::RecvFlags::empty(),
        )
        .expect("the kernel's answer, queued within the send");
        let heard = answer
            .read(&buffer[..size], |_: atomos_netlink::nftables::NfTables| {})
            .expect("the table made");
        if heard == Heard::Acknowledged {
            return;
        }
    }
}

/// A kernel of the tests' own.
#[derive(Debug, Clone, Default)]
pub(crate) struct Fake {
    /// Routes it says it has and holds not: gone between its answer and
    /// the write that takes them away, and not said again after it.
    pub(crate) ghosts: Vec<KernelRoute>,
    /// Routes it says it has at every look, and whose deletion it answers
    /// as of one not there (`ESRCH`): what a delete that does not match
    /// them -- asked of another type -- meets.
    pub(crate) stubborn: Vec<KernelRoute>,
    /// What it holds.
    pub(crate) held: Observed,
    /// The index the next link made gets.
    pub(crate) next: u32,
    /// The writes it refuses, by their words, with `EIO`.
    pub(crate) refusing: BTreeSet<String>,
    /// Whether it cannot be read.
    pub(crate) unreadable: bool,
    /// Whether its answers cannot be read as route netlink messages.
    pub(crate) undecodable: bool,
    /// How often it was read.
    pub(crate) looks: usize,
    /// Whether it takes every write and holds none.
    pub(crate) forgetful: bool,
    /// Every write it was asked, in order.
    pub(crate) asked: Vec<Action>,
    /// The links it announced administratively down, by index, until a
    /// test hands them on -- as the kernel announces every link set down,
    /// by a write of the reconciler's or by another.
    pub(crate) announced: Vec<u32>,
    /// What it holds of the devices beside: each link's features, the
    /// regulatory domain, the radios.
    pub(crate) devices: Devices,
    /// The kind of radios whose driver refuses a soft block, keeping its
    /// switches as they were.
    pub(crate) refusing_blocks: Option<rfkill::Kind>,
    /// The bridges made with no default port VLAN, by index: the
    /// reconciler's (`IFLA_BR_VLAN_DEFAULT_PVID` 0). Every other gives a
    /// port that joins it VLAN 1 as its port VLAN, untagged, as the
    /// kernel's default does.
    pub(crate) unvlanned: BTreeSet<u32>,
    /// The congestion controls it has not loaded and cannot load: a route
    /// that names one it refuses with `EINVAL`, as the kernel does
    /// (`ip_metrics_convert`: "Unknown tcp congestion algorithm").
    pub(crate) unloadable: BTreeSet<Congestion>,
}

/// An atomos machine's IPv4 configuration of a link the kernel makes: the
/// kernel's own values, but for the redirects, which the hardening module's
/// `*` lines turn off on every link and on `default` (`hardening.rs`), so
/// that a link made later starts so too.
pub(crate) fn made_configuration() -> InetConfiguration {
    InetSetting::ALL
        .into_iter()
        .map(|setting| (setting, 0))
        .collect()
}

fn refused(what: &Action, errno: i32) -> Error {
    Error::Refused {
        // As the kernel's writer says a refused write: without its addresses.
        what: format!("{what:#}"),
        source: io::Error::from_raw_os_error(errno),
        explanation: atomos_netlink::Explanation::default(),
    }
}

/// The flags a port has as it joins a bridge (`new_nbp`): it learns, every
/// kind of frame floods to it, nothing else, and no bound on its groups.
pub(crate) const JOINED: BridgePort = BridgePort {
    learning: Some(true),
    unicast_flood: Some(true),
    multicast_flood: Some(true),
    broadcast_flood: Some(true),
    isolated: Some(false),
    locked: Some(false),
    mab: Some(false),
    neighbour_suppression: Some(false),
    multicast_groups_most: Some(0),
    fast_leave: Some(false),
};

/// `EEXIST`, `ENODEV`, `EPERM`, `ENETDOWN`, `ESRCH`, `EADDRNOTAVAIL`,
/// `ENOENT`, `EIO`, `EINVAL`, `EOPNOTSUPP`.
const EEXIST: i32 = 17;
const ENODEV: i32 = 19;
const EPERM: i32 = 1;
const ENETDOWN: i32 = 100;
const ESRCH: i32 = 3;
const EADDRNOTAVAIL: i32 = 99;
const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EINVAL: i32 = 22;
const EOPNOTSUPP: i32 = 95;

impl Fake {
    /// A kernel with the loopback link, down, and these cards, down.
    pub(crate) fn with_cards(cards: &[&str]) -> Self {
        let mut fake = Self {
            next: 1,
            ..Self::default()
        };
        fake.add("lo", KernelKind::Loopback, None);
        for name in cards {
            fake.add(name, KernelKind::Device, None);
        }
        fake
    }

    /// A link the kernel gets, down, and its index.
    pub(crate) fn add(&mut self, name: &str, kind: KernelKind, parent: Option<u32>) -> u32 {
        let index = self.next;
        self.next += 1;
        self.held.links.push(KernelLink {
            index,
            name: name.to_owned(),
            hardware: None,
            kind,
            master: None,
            parent,
            up: false,
            carrier: false,
            state: OperationalState::Down,
            multicast: name != "lo",
            medium: atomos_netlink::route::Medium::Shared,
            inet: Some(made_configuration()),
            port: None,
            address: None,
            permanent_address: None,
            bond_address: None,
        });
        index
    }

    /// The index of each link, by name.
    pub(crate) fn indices(&self) -> BTreeMap<String, u32> {
        self.held
            .links
            .iter()
            .map(|link| (link.name.clone(), link.index))
            .collect()
    }

    /// The link of `index`, as the kernel holds it, to change.
    pub(crate) fn link_mut(&mut self, index: u32) -> Option<&mut KernelLink> {
        self.held.links.iter_mut().find(|link| link.index == index)
    }

    fn create(&mut self, action: &Action, name: &str, made: &Made) -> Result<(), Error> {
        if self.held.link(name).is_some() {
            return Err(refused(action, EEXIST));
        }
        let (kind, parent) = match made {
            Made::Bond { mode } => (KernelKind::Bond { mode: Some(*mode) }, None),
            Made::Vlan { parent, id } => (KernelKind::Vlan { id: *id }, Some(*parent)),
            Made::Bridge {
                vlan_filtering,
                link_local_learning,
            } => (
                KernelKind::Bridge {
                    vlan_filtering: Some(*vlan_filtering),
                    link_local_learning: Some(*link_local_learning),
                },
                None,
            ),
            Made::Dummy => (KernelKind::Dummy, None),
            Made::Macvlan { parent, mode } => {
                (KernelKind::Macvlan { mode: Some(*mode) }, Some(*parent))
            }
            Made::Wireguard => (KernelKind::Wireguard, None),
        };
        if parent.is_some_and(|parent| self.held.indexed(parent).is_none()) {
            return Err(refused(action, ENODEV));
        }
        let index = self.add(name, kind, parent);
        if matches!(made, Made::Bridge { .. }) {
            self.unvlanned.insert(index);
        }
        Ok(())
    }

    fn enslave(&mut self, action: &Action, link: u32, master: Option<u32>) -> Result<(), Error> {
        let up = self
            .held
            .indexed(link)
            .ok_or_else(|| refused(action, ENODEV))?
            .up;
        let mut opened = false;
        if let Some(master) = master {
            let found = self
                .held
                .indexed(master)
                .ok_or_else(|| refused(action, ENODEV))?;
            if up && matches!(found.kind, KernelKind::Bond { .. }) {
                return Err(refused(action, EPERM));
            }
            // A bond opens the card it takes (`bond_enslave`).
            opened = matches!(found.kind, KernelKind::Bond { .. });
        }
        let bridged = master
            .and_then(|master| self.held.indexed(master))
            .is_some_and(|master| matches!(master.kind, KernelKind::Bridge { .. }));
        if let Some(found) = self.link_mut(link) {
            found.master = master;
            found.up |= opened;
            // A port joins a bridge with the flags `new_nbp` gives it.
            found.port = bridged.then_some(JOINED);
        }
        self.held.vlans.retain(|port| port.index != link);
        // And with no VLAN where the bridge gives none -- the reconciler's
        // --, VLAN 1 untagged as its port VLAN where it does.
        if bridged && master.is_some_and(|master| !self.unvlanned.contains(&master)) {
            self.held.vlans.push(PortVlans {
                index: link,
                vlans: BTreeMap::from([(
                    1,
                    VlanMembership {
                        pvid: true,
                        untagged: true,
                    },
                )]),
            });
        }
        Ok(())
    }

    /// A bridge's options set -- its filtering by VLAN, its learning of
    /// link-local sources --: refused of a link that is none.
    fn filter(
        &mut self,
        action: &Action,
        bridge: u32,
        (filtering, learning): (bool, bool),
    ) -> Result<(), Error> {
        let found = self
            .link_mut(bridge)
            .ok_or_else(|| refused(action, ENODEV))?;
        let KernelKind::Bridge {
            vlan_filtering,
            link_local_learning,
        } = &mut found.kind
        else {
            return Err(refused(action, EOPNOTSUPP));
        };
        *vlan_filtering = Some(filtering);
        *link_local_learning = Some(learning);
        Ok(())
    }

    /// A port's flags set, each said: refused of a link that is no bridge's
    /// port, and where a port would learn sources as locked without being
    /// locked and learning (`br_setport`).
    fn flag(&mut self, action: &Action, link: u32, flags: &BridgePort) -> Result<(), Error> {
        let found = self.link_mut(link).ok_or_else(|| refused(action, ENODEV))?;
        let Some(port) = &mut found.port else {
            return Err(refused(action, EOPNOTSUPP));
        };
        let mut set = *port;
        let take = |field: &mut Option<bool>, value: Option<bool>| {
            if value.is_some() {
                *field = value;
            }
        };
        take(&mut set.learning, flags.learning);
        take(&mut set.unicast_flood, flags.unicast_flood);
        take(&mut set.multicast_flood, flags.multicast_flood);
        take(&mut set.broadcast_flood, flags.broadcast_flood);
        take(&mut set.isolated, flags.isolated);
        take(&mut set.locked, flags.locked);
        take(&mut set.mab, flags.mab);
        take(&mut set.neighbour_suppression, flags.neighbour_suppression);
        take(&mut set.fast_leave, flags.fast_leave);
        if flags.multicast_groups_most.is_some() {
            set.multicast_groups_most = flags.multicast_groups_most;
        }
        if set.mab == Some(true) && (set.locked != Some(true) || set.learning != Some(true)) {
            return Err(refused(action, EINVAL));
        }
        *port = set;
        Ok(())
    }

    /// VLANs of a port -- or of a bridge's own -- made as each says: one
    /// that is the port VLAN takes that from any other. Refused of a link
    /// that is no bridge's port, or no bridge for its own.
    fn vlans(
        &mut self,
        action: &Action,
        link: u32,
        vlans: &BTreeMap<u16, VlanMembership>,
        own: bool,
    ) -> Result<(), Error> {
        let found = self
            .held
            .indexed(link)
            .ok_or_else(|| refused(action, ENODEV))?;
        let fits = if own {
            matches!(found.kind, KernelKind::Bridge { .. })
        } else {
            found.port.is_some()
        };
        if !fits {
            return Err(refused(action, EOPNOTSUPP));
        }
        let mut table = self.held.vlans_of(link);
        for (vid, membership) in vlans {
            if membership.pvid {
                for other in table.values_mut() {
                    other.pvid = false;
                }
            }
            table.insert(*vid, *membership);
        }
        self.tabled(link, table);
        Ok(())
    }

    /// VLANs a port -- or a bridge's own -- is taken out of, in order: one
    /// it is no member of refused (`ENOENT`), those before it taken.
    fn unvlan(&mut self, action: &Action, link: u32, vids: &BTreeSet<u16>) -> Result<(), Error> {
        let mut table = self.held.vlans_of(link);
        let mut outcome = Ok(());
        for vid in vids {
            if table.remove(vid).is_none() {
                outcome = Err(refused(action, ENOENT));
                break;
            }
        }
        self.tabled(link, table);
        outcome
    }

    /// The VLANs of the link of `index` held as `table`.
    fn tabled(&mut self, index: u32, table: BTreeMap<u16, VlanMembership>) {
        self.held.vlans.retain(|port| port.index != index);
        self.held.vlans.push(PortVlans {
            index,
            vlans: table,
        });
    }

    fn add_address(&mut self, action: &Action, link: u32, local: Prefix) -> Result<(), Error> {
        if self.held.indexed(link).is_none() {
            return Err(refused(action, ENODEV));
        }
        // The kernel holds an IPv6 address on a link once, whatever its
        // length; an IPv4 address once at each.
        let held = self.held.addresses.iter().any(|address| {
            address.link == link
                && address.local.address() == local.address()
                && (local.family() == Family::Ipv6 || address.local.length() == local.length())
        });
        if held {
            return Err(refused(action, EEXIST));
        }
        self.held.addresses.push(KernelAddress {
            link,
            local,
            protocol: atomos_network_manager::kernel::PROTOCOL,
            failed: false,
        });
        if local.family() == Family::Ipv4 && local.length() < 32 {
            self.held.routes.push(KernelRoute {
                table: MAIN,
                destination: local.network(),
                gateway: None,
                link: Some(link),
                metric: 0,
                protocol: KERNEL,
                kind: UNICAST,
                congestion: None,
            });
        }
        Ok(())
    }

    fn delete_address(&mut self, action: &Action, link: u32, local: Prefix) -> Result<(), Error> {
        let before = self.held.addresses.len();
        self.held
            .addresses
            .retain(|address| !(address.link == link && address.local == local));
        if self.held.addresses.len() == before {
            return Err(refused(action, EADDRNOTAVAIL));
        }
        self.held.routes.retain(|route| {
            !(route.protocol == KERNEL
                && route.link == Some(link)
                && route.destination == local.network())
        });
        self.flushed(link);
        Ok(())
    }

    /// The IPv4 routes by the link of `link` taken away where it holds no
    /// IPv4 address any more, as the kernel takes them with the last
    /// (`fib_disable_ip`).
    pub(crate) fn flushed(&mut self, link: u32) {
        let addressed = self
            .held
            .addresses
            .iter()
            .any(|address| address.link == link && address.local.family() == Family::Ipv4);
        if !addressed {
            self.held.routes.retain(|route| {
                !(route.link == Some(link) && route.destination.family() == Family::Ipv4)
            });
        }
    }

    /// A route added, or put in the place of the one under its key where
    /// `replace`.
    fn add_route(
        &mut self,
        action: &Action,
        route: KernelRoute,
        replace: bool,
    ) -> Result<(), Error> {
        let up = route
            .link
            .and_then(|link| self.held.indexed(link))
            .is_some_and(|link| link.up);
        if !up {
            return Err(refused(action, ENETDOWN));
        }
        let metric = match (route.destination.family(), route.metric) {
            (Family::Ipv6, 0) => 1024,
            (_, metric) => metric,
        };
        let under_key = |found: &KernelRoute| {
            found.table == route.table
                && found.destination == route.destination
                && found.metric == metric
        };
        if replace {
            self.held.routes.retain(|found| !under_key(found));
        } else if self.held.routes.iter().any(under_key) {
            return Err(refused(action, EEXIST));
        }
        self.held.routes.push(KernelRoute { metric, ..route });
        Ok(())
    }

    /// A write beside the route family's objects: a link's IPv4 setting, an
    /// offload, the regulatory domain, the radios' soft blocks.
    fn beside(&mut self, action: &Action) -> Result<(), Error> {
        match action {
            Action::Configure {
                link,
                setting,
                value,
            } => {
                let found = self
                    .link_mut(link.index)
                    .ok_or_else(|| refused(action, ENODEV))?;
                found
                    .inet
                    .get_or_insert_with(made_configuration)
                    .insert(*setting, *value);
                Ok(())
            }
            Action::Offload { link, offload, on } => {
                let features = self
                    .devices
                    .features
                    .get_mut(&link.index)
                    .ok_or_else(|| refused(action, ENODEV))?;
                // The driver takes what it can change, and holds it; what
                // it cannot, it keeps -- wanted, and not so.
                features
                    .wanted
                    .bits
                    .insert(feature_bit(offload.word()), named(offload.word(), *on));
                if features.changeable.named(offload.word()) == Some(true) {
                    features
                        .active
                        .bits
                        .insert(feature_bit(offload.word()), named(offload.word(), *on));
                }
                Ok(())
            }
            Action::Country(country) => {
                let regulatory = self
                    .devices
                    .regulatory
                    .as_mut()
                    .ok_or_else(|| refused(action, ENOENT))?;
                // A country the kernel's database lacks is asked, and not
                // taken.
                if country.code() != UNKNOWN_COUNTRY {
                    country.code().clone_into(&mut regulatory.country);
                }
                Ok(())
            }
            Action::Radios { kind, blocked } => {
                // A driver that refuses a block keeps its switch as it was.
                if self.refusing_blocks == Some(*kind) {
                    return Ok(());
                }
                self.devices.radios.heard(&rfkill::Event {
                    index: 0,
                    kind: *kind,
                    operation: rfkill::Operation::ChangeAll,
                    soft: *blocked,
                    hard: false,
                });
                Ok(())
            }
            _ => Err(refused(action, EIO)),
        }
    }

    fn write(&mut self, action: &Action) -> Result<(), Error> {
        match action {
            Action::Create { name, made } => self.create(action, name, made),
            Action::Enslave { link, master } => self.enslave(
                action,
                link.index,
                master.as_ref().map(|master| master.index),
            ),
            Action::SetUp { link, up } => {
                let index = link.index;
                let found = self
                    .link_mut(index)
                    .ok_or_else(|| refused(action, ENODEV))?;
                found.up = *up;
                // A link down takes its routes with it, and is announced.
                if !*up {
                    self.held.routes.retain(|route| route.link != Some(index));
                    self.announced.push(index);
                }
                Ok(())
            }
            Action::AddAddress { link, local } => self.add_address(action, link.index, *local),
            Action::DeleteAddress { link, local } => {
                self.delete_address(action, link.index, *local)
            }
            Action::Configure { .. }
            | Action::Offload { .. }
            | Action::Country(_)
            | Action::Radios { .. } => self.beside(action),
            Action::Filter {
                bridge,
                vlan_filtering,
                link_local_learning,
            } => self.filter(
                action,
                bridge.index,
                (*vlan_filtering, *link_local_learning),
            ),
            Action::Flag { link, flags } => self.flag(action, link.index, flags),
            Action::Vlans { link, vlans, own } => self.vlans(action, link.index, vlans, *own),
            Action::Unvlan { link, vids, .. } => self.unvlan(action, link.index, vids),
            Action::AddRoute(route, _) => self.add_route(action, *route, false),
            Action::ReplaceRoute(route, _) => self.add_route(action, *route, true),
            Action::DeleteRoute(route) => {
                self.ghosts.retain(|ghost| ghost != route);
                let before = self.held.routes.len();
                self.held.routes.retain(|found| found != route);
                if self.held.routes.len() == before {
                    return Err(refused(action, ESRCH));
                }
                Ok(())
            }
            Action::AddRule(rule) => {
                let rule = ObservedRule::Marked(*rule);
                if self.held.rules.contains(&rule) {
                    return Err(refused(action, EEXIST));
                }
                self.held.rules.push(rule);
                Ok(())
            }
            Action::DeleteRule(rule) => {
                let before = self.held.rules.len();
                self.held
                    .rules
                    .retain(|found| *found != ObservedRule::Marked(*rule));
                if self.held.rules.len() == before {
                    return Err(refused(action, ENOENT));
                }
                Ok(())
            }
        }
    }
}

/// Where in what `fake` was asked the first write of these words is.
pub(crate) fn asked_at(fake: &Fake, words: &str) -> usize {
    fake.asked
        .iter()
        .position(|action| action.to_string() == words)
        .unwrap_or_else(|| panic!("never asked: {words}"))
}

/// The country the fake kernel's regulatory database lacks.
pub(crate) const UNKNOWN_COUNTRY: &str = "XX";

/// The bit ethtool numbers the feature `name` by, as the fake's sets hold
/// it: its place among the features the reconciler writes, past the few a
/// card says beside them.
pub(crate) fn feature_bit(name: &str) -> u32 {
    [
        Offload::GroList,
        Offload::UdpGroForwarding,
        Offload::VlanTagParsing,
    ]
    .iter()
    .position(|offload| offload.word() == name)
    .map_or(0, |place| 40 + u32::try_from(place).unwrap_or(0))
}

/// A bit of a verbose set, named `name`, on where `on` says.
pub(crate) fn named(name: &str, on: bool) -> Bit {
    Bit {
        name: Some(name.to_owned()),
        on,
    }
}

/// The features of the link of `index`, named `name`, each offload the
/// reconciler writes on where `on` says, the driver able to change those of
/// `changeable` alone; masked sets, so that each says its offloads.
pub(crate) fn features(index: u32, name: &str, on: bool, changeable: &[Offload]) -> Features {
    let set = |value: &dyn Fn(Offload) -> bool| Bitset {
        size: 64,
        bits: [
            Offload::GroList,
            Offload::UdpGroForwarding,
            Offload::VlanTagParsing,
        ]
        .into_iter()
        .map(|offload| {
            (
                feature_bit(offload.word()),
                named(offload.word(), value(offload)),
            )
        })
        .collect(),
        masked: true,
    };
    Features {
        card: EthtoolCard {
            index,
            name: name.to_owned(),
        },
        changeable: set(&|offload| changeable.contains(&offload)),
        wanted: set(&|_| on),
        active: set(&|_| on),
        fixed: set(&|offload| !changeable.contains(&offload)),
    }
}

impl Kernel for Fake {
    fn devices(&mut self, _: &Observed) -> Result<Devices, Error> {
        Ok(self.devices.clone())
    }

    fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        Vec::new()
    }

    fn heard(&mut self) -> Result<bool, Error> {
        Ok(false)
    }

    fn observe(&mut self) -> Result<Observed, Error> {
        self.looks += 1;
        if self.unreadable {
            return Err(Error::Socket(io::Error::from_raw_os_error(EIO)));
        }
        if self.undecodable {
            return Err(Error::Undecodable);
        }
        let mut observed = self.held.clone();
        observed.routes.extend(&self.ghosts);
        observed.routes.extend(&self.stubborn);
        Ok(observed)
    }

    fn apply(&mut self, action: &Action) -> Result<(), Error> {
        self.asked.push(action.clone());
        if self.refusing.contains(&action.to_string()) {
            return Err(refused(action, EIO));
        }
        if let Action::AddRoute(route, _) | Action::ReplaceRoute(route, _) = action
            && route
                .congestion
                .is_some_and(|control| self.unloadable.contains(&control))
        {
            return Err(Error::Refused {
                what: format!("{action:#}"),
                source: io::Error::from_raw_os_error(EINVAL),
                explanation: atomos_netlink::Explanation {
                    message: Some("Unknown tcp congestion algorithm".to_owned()),
                    ..atomos_netlink::Explanation::default()
                },
            });
        }
        if self.forgetful {
            return Ok(());
        }
        self.write(action)
    }
}

/// Where a test keeps the model across a restart: every snapshot kept, in
/// order, or refused where it is told to fail; the name it was told was
/// taken up; and the lineages it drew, counted.
#[derive(Debug, Default)]
pub(crate) struct Keeping {
    /// What was kept, in order.
    pub(crate) kept: Vec<Vec<u8>>,
    /// Whether keeping fails.
    pub(crate) failing: bool,
    /// The name of the model taken up.
    pub(crate) took: Option<String>,
    /// The lineages drawn.
    pub(crate) drawn: u8,
    /// Whether no lineage can be drawn.
    pub(crate) unrandom: bool,
}

impl Keeper for Keeping {
    fn keep(&mut self, kept: &[u8]) -> io::Result<()> {
        if self.failing {
            return Err(io::Error::from_raw_os_error(28));
        }
        self.kept.push(kept.to_vec());
        Ok(())
    }

    fn took(&mut self, name: &str) {
        self.took = Some(name.to_owned());
    }

    fn lineage(&mut self) -> io::Result<String> {
        if self.unrandom {
            return Err(io::Error::from_raw_os_error(38));
        }
        self.drawn += 1;
        Ok(lineage(self.drawn))
    }
}

/// The lineage a test numbers `which`.
pub(crate) fn lineage(which: u8) -> String {
    format!("{which:032x}")
}

/// The seconds since 1970 a test's clock starts at.
pub(crate) const WALL: u64 = 1_800_000_000;

/// The waiting as a test makes it, on a clock of its own: how long each
/// wait was allowed, whether the waits fail, and whether the kernel
/// announces anything -- each wait ends with its time, the clock moved on
/// by it.
#[derive(Debug)]
pub(crate) struct Heard {
    /// How long each wait was allowed, in order.
    pub(crate) longest: Vec<Option<Duration>>,
    /// Whether the waits fail.
    pub(crate) failing: bool,
    /// Whether no announcement ever comes.
    pub(crate) quiet: bool,
    /// What the next wait finds to warn of.
    pub(crate) notes: Vec<String>,
    /// The clock, moved by each wait and by what the test says passed.
    pub(crate) clock: Moved,
    /// The links the next wait hears announced down, by index.
    pub(crate) downs: BTreeSet<u32>,
}

impl Default for Heard {
    fn default() -> Self {
        Self {
            longest: Vec::new(),
            failing: false,
            quiet: false,
            notes: Vec::new(),
            clock: Moved::new(),
            downs: BTreeSet::new(),
        }
    }
}

impl Heard {
    /// Waits that announce nothing.
    pub(crate) fn quiet() -> Self {
        Self {
            quiet: true,
            ..Self::default()
        }
    }
}

impl Waiting for Heard {
    fn wait(&mut self, _: &[PollFd<'_>], longest: Option<Duration>) -> Result<Waited, Error> {
        self.longest.push(longest);
        if self.failing {
            return Err(Error::Socket(io::Error::from_raw_os_error(9)));
        }
        self.clock.advance(longest.unwrap_or_default());
        Ok(Waited {
            announced: !self.quiet,
            ready: !self.quiet,
        })
    }

    fn downs(&mut self) -> BTreeSet<u32> {
        std::mem::take(&mut self.downs)
    }

    fn notes(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }

    fn now(&self) -> Instant {
        self.clock.now()
    }

    fn wall(&self) -> u64 {
        WALL + self.clock.passed().as_secs()
    }
}

/// What a test's own account may do: everything.
pub(crate) const EVERYTHING: Scope = Scope {
    reads: &Kind::ALL,
    tells: &[Kind::Lease, Kind::ServedLease],
    sets: &["respond.quarantined"],
    acknowledges: true,
    administers: true,
};

/// A user database in `directory` that holds none of the table's
/// accounts: an image without its agents, whose start says nothing of
/// them.
pub(crate) fn no_agents(directory: &Path) -> Multiplexer {
    Multiplexer::serving(
        &directory.join("io.systemd.Multiplexer"),
        Records::default(),
    )
    .expect("the multiplexer serving")
}

/// A server on a socket in `directory`, the test's own account holding
/// `scope`, and the socket's path.
pub(crate) fn server(directory: &Path, scope: Scope) -> (Server, PathBuf) {
    let path = directory.join("socket");
    let server = Server::bind(&path, scopes(scope)).expect("the socket");
    (server, path)
}

/// The scopes of the tests' socket: the test's account holding `scope`,
/// and the image's firewall's writer, of another uid -- enforcement is
/// asked for at all only where one holds it.
pub(crate) fn scopes(scope: Scope) -> Scopes {
    let uid = atomos_syscall::process::geteuid().as_raw();
    let firewall = uid.wrapping_add(1).max(1);
    Scopes::of(
        &[("tester", scope), ("atomos-firewall", ANYONE)],
        |account| match account {
            "tester" => Some(uid),
            "atomos-firewall" => Some(firewall),
            _ => None,
        },
    )
}

/// The fields of `value`, an object.
pub(crate) fn fields(value: Value) -> Map<String, Value> {
    atomos_json::from_value(value).expect("an object")
}

/// The call of `method` with `parameters`.
pub(crate) fn call(method: &str, parameters: Value) -> Call {
    Call::new(method, fields(parameters))
}

/// The call of the interface's `method` with `parameters`.
pub(crate) fn ours(method: &str, parameters: Value) -> Call {
    call(&format!("{INTERFACE}.{method}"), parameters)
}

/// An LLDP TLV of type `kind` holding `information`, its header as IEEE
/// 802.1AB-2016 clause 8.4 lays it out: seven bits of type, nine of
/// length.
pub(crate) fn tlv(kind: u8, information: &[u8]) -> Vec<u8> {
    let length = information.len();
    let mut bytes = vec![
        (kind << 1) | u8::try_from(length >> 8).expect("a length of nine bits"),
        u8::try_from(length & 0xff).expect("a byte"),
    ];
    bytes.extend_from_slice(information);
    bytes
}

/// A sealed memfd of `bytes`, as the service's store makes one of the
/// model it keeps.
pub(crate) fn kept_memfd(bytes: &[u8]) -> std::os::fd::OwnedFd {
    std::os::fd::OwnedFd::from(
        atomos_syscall::fs::memfd_sealed("model", bytes).expect("a sealed memfd"),
    )
}

/// A journal that keeps each entry both as the journal's stream says it
/// and by its message, as a test reads it.
#[derive(Debug, Default)]
pub(crate) struct Both {
    /// As the stream says them.
    pub(crate) text: Vec<u8>,
    /// By their messages.
    pub(crate) recording: Recording,
}

impl Journal for Both {
    fn record(&mut self, entry: &Entry<'_>) {
        self.text.record(entry);
        self.recording.record(entry);
    }
}

/// The oracle of the service's journal (research section 4.12, roadmap
/// M21.4; REQ-NET-851): every entry `recording` holds is an instance of a
/// message of the image's one catalogue, and every field of its own is one
/// of the service's [`FIELDS`], its value a name of a link, a number, or a
/// word of a closed set -- never a sentence or a secret, whatever the entry
/// is about (research section 4.12, amended 2026-12-30).
pub(crate) fn catalogued(recording: &Recording) {
    let phases = [
        "create", "protect", "address", "up", "down", "route", "withdraw",
    ];
    let causes = [
        "start", "outside", "retry", "verdict", "request", "profile", "expiry",
    ];
    for entry in &recording.entries {
        let message = entry
            .message
            .unwrap_or_else(|| panic!("an entry of no message: {entry:?}"));
        assert!(
            atomos_journal::message::all().any(|(_, catalogued)| catalogued == message),
            "{} is not in the catalogue",
            message.id
        );
        // No address in its text: each is in a field of its own, written
        // as personal (coretech-r148's finding 1).
        for word in entry.text.split_whitespace() {
            let word = word
                .trim_start_matches(['(', '"', '\''])
                .trim_end_matches([',', ';', ':', '.', ')', '"', '\'']);
            assert!(
                word.parse::<IpAddr>().is_err() && word.parse::<Prefix>().is_err(),
                "{} says the address {word} in its text: {}",
                message.id,
                entry.text
            );
        }
        for (field, value) in &entry.fields {
            if [
                "ATOMOS_LOCAL_ADDRESS",
                "ATOMOS_DESTINATION",
                "ATOMOS_PEER_ADDRESS",
            ]
            .contains(&field.as_str())
            {
                assert!(
                    entry.personal.contains(field),
                    "{} writes {field} as no personal detail",
                    message.id
                );
            }
            let held = match field.as_str() {
                "ATOMOS_NETWORK" | "ATOMOS_LINK" | "ATOMOS_ENGINE" => {
                    InterfaceName::try_from(value.clone()).is_ok()
                }
                "ATOMOS_UID" => value.parse::<u32>().is_ok(),
                "ATOMOS_LOCAL_ADDRESS" | "ATOMOS_DESTINATION" => value.parse::<Prefix>().is_ok(),
                "ATOMOS_PEER_ADDRESS" => value.parse::<IpAddr>().is_ok(),
                "ATOMOS_GENERATION" => value.parse::<u64>().is_ok(),
                "ATOMOS_PHASE" => phases.contains(&value.as_str()),
                "ATOMOS_CAUSE" => causes.contains(&value.as_str()),
                _ => false,
            };
            assert!(
                held && FIELDS.iter().any(|name| name.word() == field),
                "{} says {field}={value}",
                message.id
            );
        }
    }
}

/// A link's name.
pub(crate) fn name(text: &str) -> InterfaceName {
    InterfaceName::try_from(text.to_owned()).expect("a link's name")
}

/// The profile `layer` has joined on `link`, where one is: its profile of
/// the key joined there.
pub(crate) fn joined_on<'a>(layer: &'a Layer, link: &InterfaceName) -> Option<&'a Profile> {
    layer
        .joined()
        .get(link)
        .and_then(|key| layer.profiles().get(key))
}

/// A prefix.
pub(crate) fn prefix(text: &str) -> Prefix {
    text.parse().expect("a prefix")
}

fn link(text: &str, kind: LinkKind, master: Option<&str>) -> Link {
    Link {
        name: name(text),
        kind,
        master: master.map(name),
    }
}

fn network(text: &str, addressing: Addressing) -> Network {
    Network {
        name: name(text),
        link: name(text),
        addressing,
        way_out: None,
    }
}

/// The hardware of a test: what it enumerated, as the test lays it out, and
/// how often it was asked.
#[derive(Debug, Default)]
pub(crate) struct Enumerated {
    /// What it says.
    pub(crate) enumeration: atomos_network_manager::enumeration::Enumeration,
    /// How often it was asked.
    pub(crate) asked: usize,
}

impl atomos_network_manager::program::Hardware for Enumerated {
    fn enumerated(
        &mut self,
    ) -> Result<atomos_network_manager::enumeration::Enumeration, std::io::Error> {
        self.asked += 1;
        Ok(self.enumeration.clone())
    }
}

/// The cards the gateway's hardware brings.
pub(crate) const CARDS: [&str; 4] = ["lan_a", "lan_b", "uplink", "lab_port"];

/// A wired card, known by its permanent address `52:54:00:00:00:<last>`:
/// in a container, where the cards are a namespace's `veth`s, an identity
/// the reconciler names nothing by.
pub(crate) fn wired(last: u8) -> LinkKind {
    LinkKind::Ethernet {
        card: atomos_network_plan::Card::PermanentAddress([0x52, 0x54, 0, 0, 0, last].into()),
    }
}

/// The gateway's links.
fn links() -> Vec<Link> {
    vec![
        link("lan_a", wired(1), Some("lan")),
        link("lan_b", wired(2), Some("lan")),
        link(
            "lan",
            LinkKind::Bond {
                mode: BondMode::Lacp,
            },
            None,
        ),
        link(
            "iot",
            LinkKind::Vlan {
                parent: name("lan"),
                id: VlanId::try_from(20).expect("an id"),
            },
            None,
        ),
        link("uplink", wired(3), None),
        link(
            "probe",
            LinkKind::Macvlan {
                parent: name("uplink"),
                mode: MacvlanMode::Private,
            },
            None,
        ),
        link(
            "lab",
            LinkKind::Bridge {
                vlan_filtering: true,
                link_local_learning: true,
                vlans: Vlans::default(),
                ports: Vec::new(),
            },
            None,
        ),
        link("lab_port", wired(4), Some("lab")),
        link("loop", LinkKind::Dummy, None),
        link(
            "vpn",
            LinkKind::Wireguard {
                port: 51820,
                key: SecretReference::try_from("vpn_key".to_owned()).expect("an entry"),
                peers: Vec::new(),
                beside: None,
            },
            None,
        ),
    ]
}

/// A gateway, as the program reads it: two cards in a bond carrying the LAN
/// and a VLAN on it, an uplink that learns its address with a macvlan
/// beside it, a bridge with a port, a dummy, and a `WireGuard` link;
/// addresses of both families, a route by a router on the LAN, one by the
/// tunnel, and a rule.
pub(crate) fn gateway() -> OrderedPlan {
    let mut uplink = network("uplink", Addressing::Learnt);
    // Its default routes keep the kernel's default: a user namespace's
    // root may name no congestion control the kernel has not loaded
    // (measurement 0397), and the namespaces' tests name their own.
    uplink.way_out = Some(WayOut {
        place: Some(Place {
            metric: 100,
            table: 1001,
        }),
        congestion: None,
    });
    let plan = Plan {
        machine: "gw01".to_owned(),
        networks: vec![
            network("lan", Addressing::Fixed),
            network("iot", Addressing::Fixed),
            uplink,
            network("lab", Addressing::Fixed),
            network("vpn", Addressing::Fixed),
        ],
        links: links(),
        addresses: vec![
            Address {
                link: name("lan"),
                local: prefix("192.168.10.1/24"),
            },
            Address {
                link: name("iot"),
                local: prefix("192.168.20.1/24"),
            },
            Address {
                link: name("lab"),
                local: prefix("2001:db8:5::1/64"),
            },
            Address {
                link: name("loop"),
                local: prefix("10.255.0.1/32"),
            },
            Address {
                link: name("vpn"),
                local: prefix("10.9.0.1/24"),
            },
        ],
        routes: vec![
            Route {
                destination: prefix("198.51.100.0/24"),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 254))),
                link: name("lan"),
                table: MAIN,
                metric: 10,
            },
            Route {
                destination: prefix("2001:db8:9::/48"),
                gateway: None,
                link: name("lab"),
                table: MAIN,
                metric: 0,
            },
            Route {
                destination: prefix("10.10.0.0/16"),
                gateway: None,
                link: name("vpn"),
                table: MAIN,
                metric: 0,
            },
        ],
        rules: vec![Rule {
            family: Family::Ipv4,
            priority: 1001,
            table: 1001,
            mark: None,
            suppress_prefix_length: Some(0),
        }],
        ..Plan::default()
    };
    // The plan holds together: the reader takes it, and the program puts
    // its links in the order they are made in -- the only plan it acts on.
    read(plan.json().as_bytes())
        .and_then(Plan::ordered)
        .expect("a plan that holds together")
}

/// The lease the gateway's uplink holds.
pub(crate) fn leased() -> Facts {
    Facts {
        contained: false,
        cards: BTreeMap::new(),
        served: BTreeMap::new(),
        leases: [(
            name("uplink"),
            Lease {
                local: prefix("203.0.113.10/24"),
                router: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
                routes: Vec::new(),
            },
        )]
        .into_iter()
        .collect(),
        ..Facts::default()
    }
}

/// The gateway's intended state with its lease.
pub(crate) fn wanted() -> Intended {
    intended(&gateway(), &Layer::default(), &leased())
}

/// A kernel with the gateway's cards, and a reconciler that has made one
/// pass on it, which made the plan whole.
pub(crate) fn converged() -> (Fake, Reconciler) {
    let mut fake = Fake::with_cards(&CARDS);
    let mut reconciler = Reconciler::new();
    let pass = reconciler.pass(&mut fake, &wanted()).expect("a pass");
    assert!(pass.converged, "{pass:?}");
    (fake, reconciler)
}

/// A wired card the plan does not declare, with a carrier or not.
pub(crate) fn wired_card(carrier: bool) -> Card {
    Card {
        wireless: false,
        carrier,
        permanent: None,
    }
}

/// A wireless card the plan does not declare, associated or not.
pub(crate) fn wireless_card(carrier: bool) -> Card {
    Card {
        wireless: true,
        carrier,
        permanent: None,
    }
}

/// A call of connection `caller` asking `asking` -- a person's, uid 1000 --,
/// answered when its transaction is made.
pub(crate) fn asked(caller: u64, asking: Asking) -> Asked {
    Asked {
        caller,
        who: "tester".to_owned(),
        uid: 1000,
        asking,
        oneway: false,
    }
}

/// A watch of the keyring's way as the test host makes it: the reading
/// end of a pipe whose writing end the test holds, told by being readable
/// -- any byte written is the change -- as the test kit looks, without a
/// wait.
#[derive(Debug)]
struct PipeWatch(std::os::fd::OwnedFd);

impl std::os::fd::AsFd for PipeWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.0)
    }
}

impl secret::Watch for PipeWatch {
    fn told(&mut self) -> bool {
        atomos_testkit::peers::readable_now(&self.0)
    }
}

/// The engines' host as a test makes it: each connection one end of a
/// pair whose other end the test holds as the engine's, each socket a
/// descriptor of the test's own. Its parts are shared, so that a test
/// keeps a copy of the host it hands the engines.
#[derive(Debug, Clone, Default)]
pub(crate) struct Hosting {
    /// The engines' ends of the connections made, in order, until a test
    /// takes them.
    pub(crate) engines: std::rc::Rc<std::cell::RefCell<Vec<std::os::unix::net::UnixStream>>>,
    /// The sockets made, by slot and card, in order.
    pub(crate) sockets: std::rc::Rc<std::cell::RefCell<Vec<(Slot, u32)>>>,
    /// Whether nothing listens for engines.
    pub(crate) unreachable: std::rc::Rc<std::cell::Cell<bool>>,
    /// Whether no socket can be made: the reconciler without `CAP_NET_RAW`.
    pub(crate) unpermitted: std::rc::Rc<std::cell::Cell<bool>>,
    /// What the lines' kernel was asked, in order: each unit made, each
    /// session connected and each mode set.
    pub(crate) ppp: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    /// Whether the kernel has no PPP: no unit can be made.
    pub(crate) unlined: std::rc::Rc<std::cell::Cell<bool>>,
    /// Whether the kernel ended the lines' sessions connected.
    pub(crate) dropped: std::rc::Rc<std::cell::Cell<bool>>,
    /// What systemd's store holds, by name: a copy of each descriptor kept.
    pub(crate) store: std::rc::Rc<std::cell::RefCell<BTreeMap<String, std::os::fd::OwnedFd>>>,
    /// Whether systemd's notification socket cannot be reached: nothing
    /// kept, nothing removed.
    pub(crate) unkept: std::rc::Rc<std::cell::Cell<bool>>,
    /// How the test's keyring answers a line's secret.
    pub(crate) keyring: std::rc::Rc<std::cell::Cell<Keyring>>,
    /// How it answers from its next connection on, where it changes after
    /// the next: a keyring that comes up between two tries.
    pub(crate) then: std::rc::Rc<std::cell::Cell<Option<Keyring>>>,
    /// The keyring's ends of the connections the reconciler made to ask,
    /// in order: the test reads what was asked on them.
    pub(crate) keyrings: std::rc::Rc<std::cell::RefCell<Vec<std::os::unix::net::UnixStream>>>,
    /// The ends a test makes each watch of the keyring's way told by, in
    /// order.
    pub(crate) watches: std::rc::Rc<std::cell::RefCell<Vec<std::os::fd::OwnedFd>>>,
}

/// The password the test's keyring answers a line's secret with.
pub(crate) const PASSWORD: &[u8] = b"the line's password";

/// How the test's keyring answers the reconciler's request for a line's
/// secret (roadmap M21.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Keyring {
    /// At once: [`PASSWORD`] in a sealed memory file beside the reply.
    #[default]
    Answers,
    /// Not yet: the test answers on its end, or ends it.
    Holds,
    /// Its end closed as it is connected: the call finds it gone.
    Closed,
    /// Its socket is not there: a connection fails with `ENOENT`.
    Absent,
    /// A connection fails for another reason than its socket not
    /// listening.
    Broken,
    /// Its socket is not there, and its way cannot be watched: inotify(7)
    /// has no watch left.
    Unwatched,
}

/// The keyring's answer to a request for a line's secret: `password` in a
/// sealed memory file beside a reply that says it is one, sent on
/// `keyring`, the keyring's end.
pub(crate) fn answer_secret(keyring: std::os::unix::net::UnixStream, password: &[u8]) {
    let memory = atomos_syscall::fs::memfd_sealed(c"a line's secret", password).expect("sealed");
    let mut connection = atomos_varlink::connection::Connection::new(
        keyring,
        1 << 16,
        atomos_varlink::connection::Descriptors::Refused,
    );
    connection.send(
        br#"{"parameters":{"secret":"password"}}"#,
        vec![std::os::fd::OwnedFd::from(memory)],
    );
    assert!(connection.flush().expect("sent"), "sent whole");
}

/// The lines' kernel of the test's own: each call kept in its host's
/// record, each unit a pipe's end.
#[derive(Debug)]
pub(crate) struct Ppp {
    calls: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    dropped: std::rc::Rc<std::cell::Cell<bool>>,
    card: String,
}

impl atomos_network_manager::hosting::line::Kernel for Ppp {
    type Unit = std::os::fd::OwnedFd;

    fn new_unit(&mut self) -> Result<Self::Unit, Errno> {
        self.calls
            .borrow_mut()
            .push(format!("unit on {}", self.card));
        std::io::pipe()
            .map(|(reader, _)| std::os::fd::OwnedFd::from(reader))
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
    }

    fn connect(
        &mut self,
        _: &Self::Unit,
        card: &str,
        established: &atomos_network_pppoe::Established,
    ) -> Result<std::os::fd::OwnedFd, Errno> {
        self.calls.borrow_mut().push(format!(
            "connect {:#x} on {card}",
            established.session.get()
        ));
        std::io::pipe()
            .map(|(reader, _)| std::os::fd::OwnedFd::from(reader))
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
    }

    fn connected(&mut self, _: &std::os::fd::OwnedFd) -> Result<(), Errno> {
        if self.dropped.get() {
            Err(Errno::NOTCONN)
        } else {
            Ok(())
        }
    }

    fn handed_unit(&mut self, handed: std::os::fd::OwnedFd) -> Result<Self::Unit, Errno> {
        self.calls
            .borrow_mut()
            .push(format!("unit handed on {}", self.card));
        Ok(handed)
    }

    fn set_mru(&mut self, _: &Self::Unit, mru: u16) -> Result<(), Errno> {
        self.calls.borrow_mut().push(format!("mru {mru}"));
        Ok(())
    }

    fn set_mtu(&mut self, _: &Self::Unit, _: &std::os::fd::OwnedFd, mtu: u16) -> Result<(), Errno> {
        self.calls.borrow_mut().push(format!("mtu {mtu}"));
        Ok(())
    }

    fn set_ipv4(
        &mut self,
        _: &Self::Unit,
        mode: atomos_syscall::ppp::NetworkProtocolMode,
    ) -> Result<(), Errno> {
        self.calls.borrow_mut().push(format!("ipv4 {mode:?}"));
        Ok(())
    }
}

impl Hosting {
    /// What systemd's store holds, as a restart is handed it: a copy of
    /// each descriptor by its name.
    pub(crate) fn kept(&self) -> Vec<(String, std::os::fd::OwnedFd)> {
        self.store
            .borrow()
            .iter()
            .map(|(name, descriptor)| {
                (
                    name.clone(),
                    descriptor.try_clone().expect("a copy of what is kept"),
                )
            })
            .collect()
    }

    /// The engine's end of the next connection not yet taken, as an
    /// engine reads it.
    pub(crate) fn engine(&self) -> atomos_varlink::connection::Connection {
        let stream = self.engines.borrow_mut().remove(0);
        atomos_varlink::connection::Connection::new(
            stream,
            1 << 20,
            atomos_varlink::connection::Descriptors::Taken,
        )
    }
}

impl Host for Hosting {
    fn keyring(&mut self) -> Result<std::os::unix::net::UnixStream, io::Error> {
        let now = self.keyring.get();
        if let Some(next) = self.then.take() {
            self.keyring.set(next);
        }
        let (ours, theirs) = match now {
            Keyring::Absent | Keyring::Unwatched => return Err(io::Error::from_raw_os_error(2)),
            Keyring::Broken => return Err(io::Error::from_raw_os_error(13)),
            Keyring::Answers | Keyring::Holds | Keyring::Closed => {
                std::os::unix::net::UnixStream::pair()?
            }
        };
        match now {
            Keyring::Answers => answer_secret(theirs.try_clone()?, PASSWORD),
            Keyring::Closed => return Ok(ours),
            Keyring::Holds | Keyring::Absent | Keyring::Broken | Keyring::Unwatched => {}
        }
        self.keyrings.borrow_mut().push(theirs);
        Ok(ours)
    }

    fn keyring_watched(&mut self) -> Result<Box<dyn secret::Watch>, secret::Unwatched> {
        if self.keyring.get() == Keyring::Unwatched {
            return Err(secret::Unwatched::Kernel {
                call: "inotify_init1",
                errno: Errno::NOSPC,
            });
        }
        let (reader, writer) = std::io::pipe().expect("a pipe");
        self.watches
            .borrow_mut()
            .push(std::os::fd::OwnedFd::from(writer));
        Ok(Box::new(PipeWatch(std::os::fd::OwnedFd::from(reader))))
    }

    fn connect(&mut self) -> Result<std::os::unix::net::UnixStream, io::Error> {
        if self.unreachable.get() {
            return Err(io::Error::from(io::ErrorKind::ConnectionRefused));
        }
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        self.engines.borrow_mut().push(theirs);
        Ok(ours)
    }

    fn socket(&mut self, slot: Slot, index: u32) -> Result<std::os::fd::OwnedFd, Errno> {
        if self.unpermitted.get() {
            return Err(Errno::PERM);
        }
        self.sockets.borrow_mut().push((slot, index));
        std::fs::File::open("/dev/null")
            .map(std::os::fd::OwnedFd::from)
            .map_err(|error| Errno::from_io_error(&error).unwrap_or(Errno::IO))
    }

    fn line(
        &mut self,
        card: &str,
    ) -> Result<Box<dyn atomos_network_manager::hosting::line::Line>, Errno> {
        if self.unlined.get() {
            return Err(Errno::NOENT);
        }
        let kernel = Ppp {
            calls: self.ppp.clone(),
            dropped: self.dropped.clone(),
            card: card.to_owned(),
        };
        atomos_network_manager::hosting::line::Carried::new(kernel, card).map(|carried| {
            Box::new(carried) as Box<dyn atomos_network_manager::hosting::line::Line>
        })
    }

    fn kept_line(
        &mut self,
        card: &str,
        unit: std::os::fd::OwnedFd,
        session: Option<(atomos_network_pppoe::Established, std::os::fd::OwnedFd)>,
    ) -> Result<Box<dyn atomos_network_manager::hosting::line::Line>, Errno> {
        if self.unlined.get() {
            return Err(Errno::NOENT);
        }
        let kernel = Ppp {
            calls: self.ppp.clone(),
            dropped: self.dropped.clone(),
            card: card.to_owned(),
        };
        atomos_network_manager::hosting::line::Carried::taken_up(kernel, card, unit, session).map(
            |carried| Box::new(carried) as Box<dyn atomos_network_manager::hosting::line::Line>,
        )
    }

    fn keep(&mut self, name: &str, descriptor: Option<BorrowedFd<'_>>) -> Result<(), io::Error> {
        if self.unkept.get() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        let mut store = self.store.borrow_mut();
        store.remove(name);
        if let Some(descriptor) = descriptor {
            store.insert(name.to_owned(), descriptor.try_clone_to_owned()?);
        }
        Ok(())
    }
}

/// The call an engine is made, read from its end of the connection, with
/// how many descriptors came beside it.
pub(crate) fn called(engine: &mut atomos_varlink::connection::Connection) -> (Call, usize) {
    let (call, handed) = called_with(engine);
    (call, handed.len())
}

/// The call `engine` was made, and the descriptors handed beside it, in
/// their order.
pub(crate) fn called_with(
    engine: &mut atomos_varlink::connection::Connection,
) -> (Call, Vec<std::os::fd::OwnedFd>) {
    loop {
        if let Some(received) = engine.received().expect("a message") {
            let atomos_varlink::message::Message::Call(call) = received.message else {
                panic!("a reply came where the call was awaited");
            };
            return (call, received.descriptors);
        }
        assert_eq!(
            engine.fill().expect("read"),
            atomos_varlink::connection::Filled::Read,
            "a call"
        );
    }
}

/// An engine's reply telling `facts`, a stream's reply that more follow.
pub(crate) fn engine_reply(facts: &[Value]) -> Vec<u8> {
    let mut parameters = Map::new();
    parameters.insert("facts".to_owned(), Value::Array(facts.to_vec()));
    atomos_varlink::message::Reply {
        continues: true,
        ..atomos_varlink::message::Reply::new(parameters)
    }
    .json()
}

/// A switch's port as an engine tells it present: its chassis by the MAC
/// address ending in `chassis`, its port `swp7`, two minutes to live, and
/// its system's name.
pub(crate) fn switch_port(chassis: u8) -> Value {
    atomos_json::json!({ "neighbour": {
        "chassisSubtype": "macAddress",
        "chassisIdentifier": format!("0200000000{chassis:02x}"),
        "portSubtype": "interfaceName",
        "portIdentifier": "73777037",
        "chassis": format!("02:00:00:00:00:{chassis:02x}"),
        "port": "swp7",
        "timeToLive": 120,
        "systemName": "core-switch",
        "managementAddresses": [],
    }})
}

/// The switch's port of [`switch_port`] as an engine tells it gone.
pub(crate) fn switch_port_gone(chassis: u8) -> Value {
    atomos_json::json!({ "neighbourGone": {
        "chassisSubtype": "macAddress",
        "chassisIdentifier": format!("0200000000{chassis:02x}"),
        "portSubtype": "interfaceName",
        "portIdentifier": "73777037",
    }})
}

/// The resolver as a test makes it: every command it was told, in order;
/// how it answers each, as the test sets it; and, where a test hands it a
/// caller's client, whether that caller had its answer when the first
/// command was told.
#[derive(Default)]
pub(crate) struct Resolved {
    pub(crate) told: Vec<Command>,
    pub(crate) answer: Answering,
    pub(crate) watched: Option<Client>,
    pub(crate) answered_first: Option<bool>,
}

/// How [`Resolved`] answers.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Answering {
    /// Each command done.
    #[default]
    Done,
    /// The flush of failed answers refused, the rest done.
    RefusingNegative,
    /// Not reached at all.
    Unreached,
    /// No resolver on the machine.
    Absent,
}

impl Resolver for Resolved {
    fn tell(&mut self, command: &Command) -> Result<Reply, resolver::Error> {
        if self.answered_first.is_none()
            && let Some(client) = self.watched.as_mut()
        {
            // Read without waiting: what the service sent before this
            // command is there already, or it was not sent.
            self.answered_first = Some(client.receive(Duration::ZERO).is_ok());
        }
        self.told.push(command.clone());
        match self.answer {
            Answering::RefusingNegative if *command == Command::FlushNegative => Ok(
                Reply::Refused("error unknown command 'flush_negative'\n".to_owned()),
            ),
            Answering::Done | Answering::RefusingNegative => Ok(Reply::Done),
            Answering::Unreached => Err(resolver::Error::Unanswered(
                atomos_unbound_control::Error::Unanswered {
                    within: resolver::WITHIN,
                },
            )),
            Answering::Absent => Err(resolver::Error::Absent {
                socket: "/run/unbound/control".into(),
            }),
        }
    }
}

/// What a test runs the loop with, besides the kernel.
pub(crate) struct Around {
    pub(crate) heard: Heard,
    pub(crate) told: Told,
    pub(crate) server: Server,
    pub(crate) keeping: Keeping,
    pub(crate) model: Model,
    pub(crate) transactions: Transactions,
    pub(crate) profiles: Option<Profiles>,
    pub(crate) engines: Engines,
    pub(crate) hardware: Enumerated,
    pub(crate) resolved: Resolved,
    pub(crate) _directory: atomos_testkit::shallow::Directory,
    pub(crate) socket: std::path::PathBuf,
    /// Every entry the loop said, by its message, since the start.
    pub(crate) recorded: Recording,
}

impl Around {
    /// Everything at its start, the test's account holding `scope`.
    pub(crate) fn of(scope: Scope) -> Self {
        // Shallow (§5d rule 31): the service binds its socket by its path.
        let directory = atomos_testkit::shallow::directory("network-manager").expect("a directory");
        let (server, socket) = server(directory.path(), scope);
        Self {
            heard: Heard::default(),
            told: Told::default(),
            server,
            keeping: Keeping::default(),
            model: Model {
                lineage: lineage(100),
                ..Model::default()
            },
            transactions: Transactions::new(gateway(), false, Layers::default()),
            profiles: None,
            // No link hears neighbours, but where a test says one does.
            engines: Engines::new(Box::new(Hosting::default()), [], []),
            hardware: Enumerated::default(),
            resolved: Resolved::default(),
            _directory: directory,
            socket,
            recorded: Recording::default(),
        }
    }

    /// `rounds` of the loop on `kernel`, and what was said.
    pub(crate) fn ran(&mut self, kernel: &mut dyn Kernel, rounds: u64) -> (u8, String) {
        self.ran_waiting(kernel, None, rounds)
    }

    /// `rounds` of the loop on `kernel`, waiting by `waiting` -- or by its
    /// own [`Heard`] where it is none --, and what was said.
    pub(crate) fn ran_waiting(
        &mut self,
        kernel: &mut dyn Kernel,
        waiting: Option<&mut dyn Waiting>,
        rounds: u64,
    ) -> (u8, String) {
        let mut journal = Both::default();
        let mut around = Surroundings {
            kernel,
            waiting: waiting.unwrap_or(&mut self.heard),
            supervisor: &mut self.told,
            server: &mut self.server,
            keeper: &mut self.keeping,
            profiles: self.profiles.as_ref(),
            engines: &mut self.engines,
            hardware: &mut self.hardware,
            resolver: &mut self.resolved,
        };
        assert_eq!(format!("{around:?}"), "Surroundings { .. }");
        let code = run(
            &mut self.transactions,
            &mut self.model,
            &mut around,
            &mut journal,
            Some(rounds),
        );
        catalogued(&journal.recording);
        self.recorded.entries.extend(journal.recording.entries);
        (code, String::from_utf8(journal.text).expect("words"))
    }

    /// A client of the socket.
    pub(crate) fn client(&self) -> Client {
        Client::connect(&self.socket, 1 << 20, Timeout::Answer.duration()).expect("a client")
    }
}

impl Default for Around {
    fn default() -> Self {
        Self::of(EVERYTHING)
    }
}

/// The next frame `socket` hears within [`Timeout::Answer`].
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
pub(crate) fn frame_heard(socket: &OwnedFd) -> Vec<u8> {
    let mut ready = [PollFd::new(socket, PollFlags::IN)];
    let within = Timespec::from(Timeout::Answer.duration());
    assert_eq!(
        poll(&mut ready, Some(&within)),
        Ok(1),
        "a frame within its timeout"
    );
    let mut buffer = vec![0; 2048];
    let (taken, _) = atomos_syscall::net::recv(
        socket,
        &mut buffer,
        atomos_syscall::net::RecvFlags::DONTWAIT,
    )
    .expect("a frame");
    buffer.truncate(taken);
    buffer
}

/// A key of one byte repeated: a private key the kernel takes as any other
/// (Curve25519 clamps it).
pub(crate) fn filled_key(byte: u8) -> Key {
    Key::init_with_mut(|key| key.fill(byte))
}
