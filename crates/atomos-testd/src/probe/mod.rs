// SPDX-License-Identifier: Apache-2.0

//! The prober: the daemon on the machine at the other end of every wire
//! (Q-144, [the prober](../../../docs/planning/the-prober.md)).
//!
//! A machine cannot say whether a port of its own answers *from a network*,
//! or whether traffic crosses between two: those are questions asked from
//! the networks. So a second machine stands on each of them — one card on
//! each wire, each card in a network namespace of its own, so that every
//! probe leaves from exactly one network — and asks.
//!
//! It is the same daemon in a test image of its own, given three files
//! through QEMU's firmware configuration device: the claims of the machine
//! under test, its networks ([`crate::claim`]'s format, and the one
//! `docs/boot/testd.md` gives the networks), and the wires — which card is on
//! which network. Where it finds them it is a prober; where it does not, it
//! answers for its own machine and nothing else.
//!
//! On each network it stands for what the network is: a client where the
//! machine runs the network and hands out addresses, the network itself where
//! the machine joins one by DHCP — the rest of the world, on one the internet
//! reaches into, and the router that translates addresses out of the
//! network's own range, on one the internet is behind and does not reach into
//! (Q-330) — and a neighbour with an address of its own beside a static one.

mod arrival;
mod audits;
pub(crate) mod clock;
pub(crate) mod crossing;
mod dhcp;
pub(crate) mod forged;
mod hub;
mod layout;
pub(crate) mod lookup;
mod pages;
mod ports;
mod provider;
mod ssh;
mod standing;
pub(crate) mod starvation;
pub(crate) mod timing;
mod tls;
mod tunnels;
mod world;

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_port::Port;
use atomos_test_world::answer::{Answer, Speaker, told};
use atomos_test_world::claim::{Check, Claim};

use self::audits::audited;
use self::crossing::answering;
use self::forged::source_port;
use self::layout::{at_the_gateways, network_of, networks, plan, provided, wires};
use self::lookup::resolved;
use self::provider::kept;
use self::tunnels::devices;
use self::world::world;
use crate::answer::{Running, output_within, start};
use crate::asked::Service;
use crate::settling;

/// Where QEMU's firmware configuration device puts what it is given.
const HANDED: &str = "/sys/firmware/qemu_fw_cfg/by_name/opt/org.atomos";

/// Where the prober keeps what it writes while it runs.
const RUN: &str = "/run/atomos-probe";

/// The port a listener answers on in every namespace, for the question of
/// whether traffic crosses at all: the echo port, which nothing on either
/// machine serves.
const CROSSING: Port = Port::tcp(7);

/// What the prober asks at an address, or sends across the machine: a
/// port, or an echo -- the one way through the machine that is no port
/// (Q-255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// A connection, or a datagram, at a port.
    Port(Port),
    /// An echo request.
    Echo,
}

impl std::fmt::Display for Asked {
    /// As a claim writes it, `tcp/22` -- and an echo as `icmp`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port(port) => f.write_str(&port.written()),
            Self::Echo => f.write_str("icmp"),
        }
    }
}

/// How long the machine under test is given to take an address, or to hand
/// one out: it boots after the prober and may still be settling.
const ARRIVING: Duration = Duration::from_secs(180);

/// Where the prober stands on a network the machine dials by PPPoE: beyond
/// the provider `atomos test` stands in front of it, which hands the machine
/// [`DIALLED`] and answers for it there -- the specification's addresses,
/// which the provider has too (docs/boot/testd.md).
const BEYOND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 254);
const DIALLED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

/// Where the prober stands on a network the internet reaches into that it
/// hands the machine an address on: as an internet provider's network does,
/// with an address that
/// is nobody's private one -- which a provider of the domain keeps, and
/// would not keep a private one -- and the machine at [`LEASED`]: of the
/// range RFC 2544 sets aside for testing networks, which nothing on the
/// internet routes, apart from the documentation's the world's servers and
/// the provider a machine dials stand in.
const PROVIDING: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const LEASED: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 10);

/// The namespace the internet between the ways out it stands on is
/// ([`Prober::internet`]).
const INTERNET: &str = "internet";

/// How long the provider is waited for to hold the record a claim asks: what
/// a program that just started takes to learn its address and keep it.
const KEEPING: Duration = Duration::from_secs(15);

/// How long one probe may take.
const PATIENCE: Duration = Duration::from_secs(30);

/// A network the machine under test declares, as its test image says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Network {
    pub(crate) name: String,
    /// Whether the machine runs it, rather than joins it.
    pub(crate) provider: bool,
    pub(crate) address: Address,
    pub(crate) vlan: Option<u16>,
    /// What the internet is to it (Q-330).
    pub(crate) internet: Internet,
    /// The first and the last address it hands out, where it does.
    pub(crate) range: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Its own range, where somebody else hands the machine an address out
    /// of one -- which the prober, standing for that somebody, hands out of
    /// -- as its first address and prefix length.
    pub(crate) subnet: Option<(Ipv4Addr, u8)>,
}

/// What the internet is to a network, as its configuration says (Q-330).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Internet {
    /// It is not behind it.
    None,
    /// It is behind it and does not reach in: the prober stands for the
    /// router that translates addresses, and the network is an inward one.
    Outbound,
    /// It reaches in: the prober stands for the internet itself.
    Exposed,
}

impl Network {
    /// Whether the internet reaches into it.
    pub(crate) fn exposed(&self) -> bool {
        self.internet == Internet::Exposed
    }

    /// Whether it is a way out: the internet behind it, reaching in or not.
    pub(crate) fn way_out(&self) -> bool {
        self.internet != Internet::None
    }
}

/// How the machine under test is addressed on a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Address {
    Dhcp,
    Pppoe,
    Static { address: Ipv4Addr, prefix: u8 },
}

/// One of the prober's cards, and the network its wire is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wire {
    pub(crate) network: String,
    /// Its hardware address, in lower case.
    pub(crate) mac: String,
    /// Whether the network is carried on the wire tagged, under its VLAN id.
    pub(crate) tagged: bool,
}

/// How the prober stands on one network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stand {
    /// A client: it takes an address from the machine, which runs the
    /// network.
    Client,
    /// A client of another machine of the project, which runs the network
    /// the machine under test joins: it takes an address from that one, and
    /// finds the machine under test by its name, which that one's resolver
    /// answers (docs/planning/the-project-test-world.md).
    Leased,
    /// The network itself: it hands the machine `target` and is the way out,
    /// at `own`, both of a network of `prefix`.
    Server {
        own: Ipv4Addr,
        target: Ipv4Addr,
        prefix: u8,
    },
    /// A neighbour, with an address of its own beside the machine's static
    /// one.
    Beside { own: Ipv4Addr },
    /// The world beyond the provider the machine dials, at `own`, the
    /// machine at `target` on the provider's far side.
    Beyond { own: Ipv4Addr, target: Ipv4Addr },
    /// A device on a network of its own `WireGuard` makes, joined through its
    /// tunnel from the internet (Q-159).
    Peer,
    /// Not stood on, and why.
    Not(&'static str),
}

/// The prober on one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Side {
    pub(crate) network: Network,
    /// The card it stands on -- none for a network of its own `WireGuard`
    /// makes, stood on through a device's tunnel instead.
    pub(crate) wire: Option<Wire>,
    /// The namespace its card is moved into.
    pub(crate) namespace: String,
    pub(crate) stand: Stand,
    /// The name the machine under test is found by, where another machine
    /// runs the network ([`Stand::Leased`]) -- or, for a class's device,
    /// whose name only it knows, its card's hardware address there.
    pub(crate) named: Option<String>,
    /// Another device of the class booted beside a class's device, by its
    /// card there: what it is to be told apart from.
    pub(crate) another: Option<String>,
}

/// A network another machine of the project runs, as `atomos test` hands
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Provided {
    pub(crate) network: String,
    /// How the machine under test is found there: the name it is answered
    /// by, or a class's device's card.
    pub(crate) found_by: String,
    /// Another device of its class beside it, by its card there.
    pub(crate) another: Option<String>,
}

impl Side {
    /// The machine under test's address on this network, where it is known
    /// before anything runs.
    pub(crate) fn target(&self) -> Option<Ipv4Addr> {
        match (self.stand, self.network.address) {
            (Stand::Server { target, .. } | Stand::Beyond { target, .. }, _) => Some(target),
            (Stand::Not(_), _) => None,
            (_, Address::Static { address, .. }) => Some(address),
            _ => None,
        }
    }

    /// The network's addresses, as a route names them.
    pub(crate) fn subnet(&self) -> Option<String> {
        match (self.stand, self.network.address) {
            (Stand::Server { own, prefix, .. }, _) => {
                Some(format!("{}/{prefix}", network_of(own, prefix)))
            }
            (Stand::Beyond { own, .. }, _) => Some(format!("{}/24", network_of(own, 24))),
            (Stand::Not(_), _) => None,
            (_, Address::Static { address, prefix }) => {
                Some(format!("{}/{prefix}", network_of(address, prefix)))
            }
            _ => None,
        }
    }
}

/// What the prober is handed: the other machine's claims, its networks, its
/// world and the wires.
pub(crate) struct Handed {
    pub(crate) claims: String,
    pub(crate) networks: String,
    pub(crate) world: String,
    pub(crate) wires: String,
    /// The world's clock: the certificate for every time server the machine
    /// keeps time from, and its key.
    pub(crate) clock: String,
    /// The instance's root, as the operator gives it to the devices: from
    /// the keys directory (Q-198), and empty where the test had none.
    pub(crate) authority: String,
    /// The devices whose files the keys directory holds, which the prober
    /// joins as (Q-159): empty where it holds none.
    pub(crate) devices: String,
    /// What the provider of the machine's domain holds to, its secret among
    /// it (Q-135, Q-170): empty where the machine keeps no domain.
    pub(crate) provider: String,
    /// The backup hub that pulls the machine, its keys among it (Q-454):
    /// empty where nothing pulls it, or a machine of the project is booted
    /// beside it as its hub.
    pub(crate) hub: String,
    /// The private halves of the SSH keys the build made the accounts, as
    /// the operator logs in with them (Q-159): an account and its key a
    /// line, the key escaped as the claims are; empty where it made none.
    pub(crate) logins: String,
    /// The claims the run leaves out (Q-187), a claim's id a line: empty
    /// where it leaves out none.
    pub(crate) left_out: String,
    /// The networks another machine of the project runs, each with the name
    /// the machine under test is answered by there: a network and a name a
    /// line, tab-separated; empty where the machine is tested alone.
    pub(crate) provided: String,
    /// That it asks no round of its own, only what it is asked on its line:
    /// the boot that breaks what the machine claims, which the first boot's
    /// round answered already.
    pub(crate) unasked: bool,
    /// The DHCP client's scripts, written as this was read -- before the
    /// daemon has a thread that forks (§5d rule 36) -- or why they were not.
    pub(crate) scripts: Result<(), String>,
}

/// Everything but what holds a secret -- the clock's key, the devices'
/// private halves, the provider's secret, the hub's keys and the accounts'
/// SSH keys -- which a failed test or a log line would print (CONTRIBUTING
/// §5d rule 48).
impl std::fmt::Debug for Handed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Handed")
            .field("claims", &self.claims)
            .field("networks", &self.networks)
            .field("world", &self.world)
            .field("wires", &self.wires)
            .field("authority", &self.authority)
            .field("left_out", &self.left_out)
            .field("provided", &self.provided)
            .field("unasked", &self.unasked)
            .field("scripts", &self.scripts)
            .finish_non_exhaustive()
    }
}

/// What the prober was handed, if it was handed anything. The world may be
/// left out, by a machine that expects nothing of it.
pub(crate) fn handed() -> Option<Handed> {
    // The device's driver is a module the kernel loads when it finds the
    // device; where nothing loaded it yet, asking costs nothing, and on a
    // machine without the device it finds nothing.
    if !Path::new(HANDED).exists() {
        let _ = output_within(&["modprobe", "qemu_fw_cfg"], PATIENCE);
    }
    read_handed(Path::new(HANDED), Path::new(RUN))
}

/// What was handed in `from`, an entry a directory with its `raw` file as
/// QEMU's firmware configuration shows it -- and, where it was handed
/// anything, the DHCP client's scripts written into `run`.
fn read_handed(from: &Path, run: &Path) -> Option<Handed> {
    let read = |name: &str| std::fs::read_to_string(from.join(name).join("raw")).ok();
    Some(Handed {
        claims: read("claims")?,
        networks: read("networks")?,
        world: read("world").unwrap_or_default(),
        wires: read("wires")?,
        clock: read("clock").unwrap_or_default(),
        authority: read("authority").unwrap_or_default(),
        devices: read("devices").unwrap_or_default(),
        provider: read("provider").unwrap_or_default(),
        hub: read("hub").unwrap_or_default(),
        logins: read("logins").unwrap_or_default(),
        left_out: read("left-out").unwrap_or_default(),
        provided: read("provided").unwrap_or_default(),
        unasked: read("unasked").is_some(),
        scripts: dhcp::scripts(run),
    })
}

/// A device the prober joins as (Q-159): the network it joins and its name,
/// its address there and the machine's, its private half, the machine's
/// public half and the port it is reached on, and what goes through its
/// tunnel -- what the file the build handed it says.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Device {
    network: String,
    name: String,
    own: Ipv4Addr,
    target: Ipv4Addr,
    private: String,
    server: String,
    port: u16,
    allowed: Vec<String>,
}

/// Everything but the private half, which a failed test or a log line
/// would print (CONTRIBUTING §5d rule 48).
impl std::fmt::Debug for Device {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Device")
            .field("network", &self.network)
            .field("name", &self.name)
            .field("own", &self.own)
            .field("target", &self.target)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Where the prober stands as a device (Q-159): its namespace, the tunnel's
/// interface that was moved there, where the machine is reached, and the
/// device.
#[derive(Debug, Clone)]
struct Joined {
    namespace: String,
    interface: String,
    endpoint: String,
    device: Device,
}

/// A server of the world's that a disturbance takes away and gives back
/// (Q-187): what it serves, the command that starts it, and it while it
/// runs.
#[derive(Debug)]
struct Served {
    service: Service,
    argv: Vec<String>,
    running: Option<Running>,
}

/// The prober on its wires, once they are up.
struct Prober {
    sides: Vec<Side>,
    /// The machine's address on each network it was handed one on, by name.
    targets: BTreeMap<String, Ipv4Addr>,
    /// Another device of a class's, beside the one under test, by the
    /// network it was found on.
    others: BTreeMap<String, Ipv4Addr>,
    /// The prober's own address on each network, by name.
    own: BTreeMap<String, Ipv4Addr>,
    /// What the prober was handed with its address on each network another
    /// machine hands it one on -- the server, by the identifier it handed
    /// with it, and the domain it named -- and nothing where it was handed
    /// none.
    leased: BTreeMap<String, dhcp::Lease>,
    /// What the prober learnt of each network's DHCP since the machine was
    /// last [`unsettled`](Prober::unsettled).
    settled: std::sync::Mutex<dhcp::Settled>,
    /// The port a route narrowed to ports is crossed on, by its two
    /// networks: one it lets through, as a route open to every port is
    /// crossed on the echo port.
    narrowed: BTreeMap<(String, String), Port>,
    /// Each network the machine was not there on when the prober stood
    /// there and waited for it ([`arrival`]), and why: every claim asked of
    /// it there answers so.
    absent: BTreeMap<String, String>,
    /// What runs for as long as the prober does: the listeners, the
    /// provider, the clock, each stopped when it is dropped.
    running: Vec<Running>,
    /// The DHCP servers and the resolvers, which a disturbance takes away
    /// and gives back.
    served: Vec<Served>,
    /// The instance's root, which the operator gives the devices, where the
    /// test was handed it (Q-198): what a server of the internal CA's is
    /// trusted by.
    instance_root: Option<PathBuf>,
    /// Where it stands as each device it was handed the file of (Q-159) --
    /// or why it stands as none: the machine is not reached from the
    /// internet through it.
    joined: Result<Vec<Joined>, String>,
    /// Where the provider the machine keeps its domain with keeps what it
    /// was told, and the machine's address as the world sees it (Q-135) --
    /// or why the prober stands for none.
    provided: Result<(PathBuf, Ipv4Addr), String>,
    /// The key each account logs in with, where the test was handed it, by
    /// the account's name (Q-159).
    logins: BTreeMap<String, PathBuf>,
}

/// Run `argv`, and say what went wrong if it did not work.
fn run(argv: &[&str]) -> Result<String, String> {
    let ran = output_within(argv, PATIENCE)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!("{}: {}", argv.join(" "), ran.said.trim()))
    }
}

/// This daemon, as the program a namespace runs to serve DHCP or to listen:
/// its path exactly as the kernel gives it.
pub(crate) fn itself() -> Result<PathBuf, String> {
    this_program(std::env::current_exe())
}

/// The path of this daemon as the kernel `found` it, or why it is not
/// known.
fn this_program(found: std::io::Result<PathBuf>) -> Result<PathBuf, String> {
    found.map_err(|error| format!("where this daemon is: {}", atomos_error::said(&error)))
}

/// `path` as an argument a command is given as text: its own bytes, which
/// must be UTF-8 -- a path that is not is refused rather than handed on
/// with its bytes replaced, which would name another program, or none.
pub(crate) fn as_argument(path: &Path) -> Result<String, String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        format!(
            "{}: the path is not UTF-8, so no command can be given it",
            path.display()
        )
    })
}

/// Where the kernel lists the machine's cards, each by its name.
const CARDS: &str = "/sys/class/net";

/// The name the kernel gives the card with this hardware address.
fn card(mac: &str) -> Result<String, String> {
    card_in(Path::new(CARDS), mac)
}

/// The name of the card with the hardware address `mac` among those
/// `cards` lists, a directory each with its `address` as sysfs has it.
fn card_in(cards: &Path, mac: &str) -> Result<String, String> {
    let listed = std::fs::read_dir(cards).map_err(|error| atomos_error::said(&error))?;
    for card in listed.flatten() {
        let address = std::fs::read_to_string(card.path().join("address")).unwrap_or_default();
        if address.trim().eq_ignore_ascii_case(mac) {
            return Ok(card.file_name().to_string_lossy().into_owned());
        }
    }
    Err(format!("no card has the hardware address {mac}"))
}

impl Prober {
    /// Start a server of the world's, kept as one a disturbance takes away.
    fn serving(&mut self, service: Service, argv: &[&str]) -> Result<(), String> {
        self.served.push(Served {
            service,
            argv: argv.iter().map(|word| (*word).to_owned()).collect(),
            running: Some(start(argv)?),
        });
        Ok(())
    }

    /// Every server of `service` taken away, or given back -- started as it
    /// was, so that a DHCP server hands out from the leases it kept: how
    /// many there are.
    fn served(&mut self, service: Service, there: bool) -> Result<usize, String> {
        let mut count = 0;
        for served in self
            .served
            .iter_mut()
            .filter(|served| served.service == service)
        {
            count += 1;
            if !there {
                served.running = None;
            } else if served.running.is_none() {
                let argv: Vec<&str> = served.argv.iter().map(String::as_str).collect();
                served.running = Some(start(&argv)?);
            }
        }
        Ok(count)
    }

    /// The machine at `address` on `network` from now on: a session dialled
    /// again is handed the next address, as a provider's are. The world asks
    /// it there; on the exposed network the provider's record is held to it,
    /// each device that joins from the internet sends to it, as a device that
    /// reaches the machine by its name looks the name up again, and Let's
    /// Encrypt's stand-in validates its sites there.
    fn moved(&mut self, network: &str, address: Ipv4Addr) -> Result<(), String> {
        let side = self
            .sides
            .iter_mut()
            .find(|side| side.network.name == network)
            .ok_or_else(|| format!("the prober stands on no network {network}"))?;
        let Stand::Beyond { own, .. } = side.stand else {
            return Err(format!(
                "the machine's address on {network} is not one a provider hands it"
            ));
        };
        side.stand = Stand::Beyond {
            own,
            target: address,
        };
        let public = side.network.exposed();
        self.targets.insert(network.to_owned(), address);
        if !public {
            return Ok(());
        }
        if let Ok((_, target)) = &mut self.provided {
            *target = address;
        }
        if let Ok(joined) = &mut self.joined {
            for stood in joined.iter_mut() {
                stood.endpoint = format!("{address}:{}", stood.device.port);
                run(&[
                    "ip",
                    "netns",
                    "exec",
                    &stood.namespace,
                    "wg",
                    "set",
                    &stood.interface,
                    "peer",
                    &stood.device.server,
                    "endpoint",
                    &stood.endpoint,
                ])?;
            }
        }
        Ok(())
    }

    fn side(&self, network: &str) -> Option<&Side> {
        self.sides.iter().find(|side| side.network.name == network)
    }

    /// Where the prober stands on `network`, and the machine's address on
    /// `on` that it asks there -- or why it cannot ask from there.
    fn approach(&self, network: &str, on: &str) -> Result<(&Side, Ipv4Addr), String> {
        let Some(from) = self.side(network) else {
            return Err(format!("no wire is on {network}"));
        };
        if let Stand::Not(why) = from.stand {
            return Err(format!("{network}: {why}"));
        }
        let Some(address) = self.targets.get(on).copied() else {
            return Err(format!("the machine's address on {on} is not known"));
        };
        if let Some(why) = self.absent.get(on) {
            return Err(why.clone());
        }
        Ok((from, address))
    }

    /// The answer to one claim asked again, of a machine that may have
    /// settled, been broken or been mended since it was last asked: what the
    /// prober learnt of DHCP on the network the claim is asked from is
    /// forgotten first ([`Prober::unsettled_on`]), and the claim asked as
    /// [`Prober::answered`] asks it. What other networks answered stands:
    /// each claim asked again of them forgets theirs in turn.
    fn answered_again(&self, claim: &Claim, afresh: bool) -> Option<Answer> {
        if let Some(network) = asked_from(&claim.check) {
            self.unsettled_on(network);
        }
        self.answered(claim, afresh)
    }

    /// The answer to one claim, if it is one of the prober's -- asked
    /// `afresh` where it would otherwise be answered from what the prober
    /// learnt standing on the wires: whether the machine hands it an
    /// address, which a machine broken since may no longer do. One arm a
    /// kind: what the machine answers about itself is none of the
    /// prober's, and said so by its kind.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind of claim, exhaustive, so that a kind added and neither asked \
                  here nor said to be the machine's is a compile error"
    )]
    fn answered(&self, claim: &Claim, afresh: bool) -> Option<Answer> {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        Some(match &claim.check {
            Check::PortReachableFrom { network, on, port } => {
                self.approached((network, on), Asked::Port(*port), true, afresh)
            }
            Check::PortNotReachableFrom { network, on, port } => {
                self.approached((network, on), Asked::Port(*port), false, afresh)
            }
            // An echo to the machine's own address on the network it is sent
            // from (Q-255).
            Check::EchoAnswered { network, answered } => {
                self.approached((network, network), Asked::Echo, *answered, afresh)
            }
            // A route: on a port it lets through, or the echo port.
            Check::RoutesFrom { from, to } => {
                let crossed = self
                    .narrowed
                    .get(&(from.clone(), to.clone()))
                    .map_or(CROSSING, |port| *port);
                self.crossing(from, to, Asked::Port(crossed), true)
            }
            // Nothing crosses at all -- tried on a port no route open to some
            // ports carries -- or not on this port.
            Check::DoesNotRouteFrom { from, to, port } => match port {
                None => self.crossing(from, to, Asked::Port(CROSSING), false),
                Some(port) => self.crossing(from, to, Asked::Port(*port), false),
            },
            Check::ForwardsPort { from, to, port } => {
                self.crossing(from, to, Asked::Port(*port), true)
            }
            // An echo, which crosses by a rule of its own.
            Check::Echoed { from, to, answered } => self.crossing(from, to, Asked::Echo, *answered),
            Check::SshAudited { network, on } => match self.approach(network, on) {
                Ok((from, address)) => audited(&from.namespace, address),
                Err(why) => unasked(why),
            },
            Check::JoinedAs { network, peer, out } => self.as_device(network, peer, *out),
            Check::LogsIn { network, account } => self.as_the_operator(network, account),
            Check::Kept { domain } => match &self.provided {
                Ok((directory, target)) => kept(directory, domain, *target),
                Err(why) => unasked(why.clone()),
            },
            Check::TlsAudited(server) => self.as_an_auditor(
                (&server.network, &server.on),
                &server.name,
                server.port,
                server.speaks,
            ),
            // A neighbour, asked for on the wire: answered by the machine,
            // or by nobody that is the machine.
            Check::AnswersFor {
                network,
                address,
                answered,
            } => match self.approach(network, network) {
                Ok((side, own)) => answering(&side.namespace, own, address, *answered),
                Err(why) => unasked(why),
            },
            // A handshake from a forged source, and a flood of them, and an
            // honest one below the SYN proxy's threshold: each SYN of the
            // prober's own from a port of its own, a new one each time it is
            // asked.
            Check::Synproxied {
                network,
                port,
                scale,
            } => self.synproxied(network, *port, *scale, &run),
            Check::WindowScaled {
                network,
                port,
                scale,
            } => self.window_scaled(
                network,
                *port,
                *scale,
                (&run, source_port(SystemTime::now())),
            ),
            Check::Unspoofed {
                network,
                forged,
                port,
            } => self.unspoofed(
                (network, forged),
                *port,
                (&run, source_port(SystemTime::now())),
            ),
            Check::BogonRefused { network, port } => {
                self.bogon_refused(network, *port, (&run, source_port(SystemTime::now())))
            }
            Check::AnsweredAfar { network, port } => {
                self.answered_afar(network, *port, (&run, source_port(SystemTime::now())))
            }
            Check::Resolves(asked) => match self.approach(&asked.network, &asked.on) {
                Ok((from, resolver)) => resolved(
                    (&from.namespace, &asked.network),
                    resolver,
                    &asked.name,
                    (asked.address.as_deref(), asked.dnssec),
                    asked.answered,
                ),
                Err(why) => unasked(why),
            },
            Check::Page(asked) => self.browsed(
                (&asked.network, &asked.on),
                &asked.url,
                (asked.status, asked.seconds, asked.contains.as_deref()),
                asked.answered,
            ),
            Check::Certified(asked) => self.certified(
                (&asked.network, &asked.on),
                &asked.name,
                asked.port,
                asked.answered,
            ),
            Check::Clocked {
                network,
                on,
                answered,
            } => self.timed(network, on, *answered),
            Check::Leased {
                network,
                within,
                answered,
            } => self.handed(network, within, *answered),
            Check::Apart { network } => self.apart(network),
            Check::DhcpFloodWithstood { network, flood } => self.flood_withstood(
                (network, *flood),
                (&run, &std::thread::sleep),
                std::path::Path::new("/dev/urandom"),
            ),
            // From the prober's own hardware addresses: the one that holds
            // the name first, where one is to, and the one that asks after.
            Check::NameRefused {
                network,
                name,
                asking,
                holder,
            } => {
                let asking: Vec<&str> = holder.iter().chain([asking]).map(String::as_str).collect();
                self.refused_name((network, name), &asking, (&run, &std::thread::sleep))
            }
            Check::Exposed {
                network,
                on,
                ports,
                answered,
            } => self.scanned((network, on), ports, *answered, afresh),
            Check::Encrypted {
                network,
                on,
                port,
                answered,
            } => self.spoken((network, on), *port, *answered),
            Check::Latency {
                network,
                on,
                port,
                within,
                answered,
            } => self.waited((network, on), *port, *within, *answered),
            Check::Audited {
                network,
                on,
                target,
                answered,
            } => self.audited_by((network, on), target, *answered),
            Check::FileEquals { .. }
            | Check::FileContains { .. }
            | Check::PathIs { .. }
            | Check::SymlinkTargetEndsWith { .. }
            | Check::CommandOutputContains { .. }
            | Check::CommandOutputExcludes { .. }
            | Check::CommandSucceeds { .. }
            | Check::FileMode { .. }
            | Check::FileAcl { .. }
            | Check::FileModeFromSource { .. }
            | Check::FileOwner { .. }
            | Check::FileGroup { .. }
            | Check::TreeMatchesSource { .. }
            | Check::FileMatchesSource { .. }
            | Check::ClockAnswers { .. }
            | Check::IngressVerdicts
            | Check::IngressAttached { .. }
            | Check::IngressJudged { .. }
            | Check::IngressServed { .. }
            | Check::DhcpHeldBack { .. }
            | Check::IngressLatePort { .. }
            | Check::IngressVlanRemade { .. }
            | Check::IngressPrivilegeUnheld
            | Check::HardwareSeen { .. }
            | Check::ArtefactExists { .. }
            | Check::TimeZoneIs { .. }
            | Check::ConsoleKeymapIs { .. }
            | Check::MachineIdKept
            | Check::UdfMountedReadOnly { .. }
            | Check::WiresEncrypted
            | Check::NoPrivateKeyMaterial { .. }
            | Check::Unbuilt { .. }
            | Check::NoLogFiles { .. }
            | Check::DefaultApplication { .. }
            | Check::ManualPage { .. } => return None,
        })
    }
}

/// The network a claim the prober asks is asked from, where it is asked
/// from one: whose DHCP the prober forgets before it asks it again.
fn asked_from(check: &Check) -> Option<&str> {
    Some(match check {
        Check::PortReachableFrom { network, .. }
        | Check::PortNotReachableFrom { network, .. }
        | Check::EchoAnswered { network, .. }
        | Check::Synproxied { network, .. }
        | Check::WindowScaled { network, .. }
        | Check::Unspoofed { network, .. }
        | Check::BogonRefused { network, .. }
        | Check::AnsweredAfar { network, .. }
        | Check::Clocked { network, .. }
        | Check::Apart { network }
        | Check::NameRefused { network, .. }
        | Check::Leased { network, .. }
        | Check::Exposed { network, .. }
        | Check::Encrypted { network, .. }
        | Check::Audited { network, .. }
        | Check::SshAudited { network, .. }
        | Check::Latency { network, .. }
        | Check::JoinedAs { network, .. }
        | Check::LogsIn { network, .. }
        | Check::AnswersFor { network, .. }
        | Check::DhcpFloodWithstood { network, .. } => network,
        Check::RoutesFrom { from, .. }
        | Check::ForwardsPort { from, .. }
        | Check::DoesNotRouteFrom { from, .. }
        | Check::Echoed { from, .. } => from,
        Check::Resolves(asked) => &asked.network,
        Check::Page(asked) => &asked.network,
        Check::Certified(asked) => &asked.network,
        Check::TlsAudited(server) => &server.network,
        Check::Kept { .. }
        | Check::FileEquals { .. }
        | Check::FileContains { .. }
        | Check::PathIs { .. }
        | Check::SymlinkTargetEndsWith { .. }
        | Check::CommandOutputContains { .. }
        | Check::CommandOutputExcludes { .. }
        | Check::CommandSucceeds { .. }
        | Check::FileMode { .. }
        | Check::FileAcl { .. }
        | Check::FileModeFromSource { .. }
        | Check::FileOwner { .. }
        | Check::FileGroup { .. }
        | Check::TreeMatchesSource { .. }
        | Check::FileMatchesSource { .. }
        | Check::ClockAnswers { .. }
        | Check::IngressVerdicts
        | Check::IngressAttached { .. }
        | Check::IngressJudged { .. }
        | Check::IngressServed { .. }
        | Check::DhcpHeldBack { .. }
        | Check::IngressLatePort { .. }
        | Check::IngressVlanRemade { .. }
        | Check::IngressPrivilegeUnheld
        | Check::HardwareSeen { .. }
        | Check::ArtefactExists { .. }
        | Check::TimeZoneIs { .. }
        | Check::ConsoleKeymapIs { .. }
        | Check::MachineIdKept
        | Check::UdfMountedReadOnly { .. }
        | Check::WiresEncrypted
        | Check::NoPrivateKeyMaterial { .. }
        | Check::Unbuilt { .. }
        | Check::NoLogFiles { .. }
        | Check::DefaultApplication { .. }
        | Check::ManualPage { .. } => return None,
    })
}

/// Who asks a claim beside the others, if anybody does: a client on a
/// network's wire asking the machine itself -- a port, an echo -- one thing
/// at a time as one client asks; or the scanner, which scans every port of
/// each network one network at a time, as one scan already sends all a
/// machine is sent at once.
///
/// Only what is asked of the machine itself: every limit its firewall puts
/// on what reaches it is a client's own -- an opening's, keyed on the
/// sender's address or card, and an echo's, on its address -- so one client
/// asking beside another is counted as when it asked alone. What crosses it
/// is not: a route's rate is the route's, and a group's the group's
/// together, and a probe dropped by one shared with a probe beside it would
/// be a route that held for the wrong reason. Those, and DHCP, whose client
/// takes the wire's address, are asked by nobody beside. Nor are the
/// handshakes from forged sources: a flood of SYNs fills the queues of the
/// machine and of the wire it is sent on, and what a client asks beside it
/// would fail for the flood's sake; and the SYN of a source no internet
/// sender has is sent from an address the prober's wire holds for the
/// while.
///
/// That rests on the firewall's guards (`guards` in the firewall module)
/// staying a client's own and an opening's: a limit on all of a sender's new
/// connections to the machine would let the scan from a network drop what
/// that network's client asks beside it -- a closed port held for the wrong
/// reason -- and would have to be met here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Asker<'a> {
    Client(&'a str),
    Scanner,
}

fn asker(claim: &Claim) -> Option<Asker<'_>> {
    match &claim.check {
        Check::Exposed { .. } => Some(Asker::Scanner),
        Check::PortReachableFrom { network, on, port }
        | Check::PortNotReachableFrom { network, on, port }
            if !(*port == Port::udp(67) && network == on) =>
        {
            Some(Asker::Client(network))
        }
        Check::EchoAnswered { network, .. } => Some(Asker::Client(network)),
        _ => None,
    }
}

/// The prober's answers to `claims`, in their order: what each [`Asker`]
/// asks, asked beside what the others ask -- each one thing at a time, and
/// so held to the rates the machine's firewall allows a client as before --
/// then the names asked for, every one beside the others ([`named`]), and
/// then the rest, one by one. A port the firewall drops is a connection
/// waited for until it is given up, and the waits of four networks, one
/// after another and after the scans, were the round's longest part; a name
/// asked for waits the service that names the leases its time, fifteen
/// seconds, and the names of a network one after the other were the next
/// (stage 3 at 4ddb22d9 and at c4329a0a: three of them, forty-five seconds
/// of every round). Beside the names, the client that holds a lease is
/// made known on every network a flood is sent on ([`flooded_on`]), which
/// the floods, one after another, then wait for no more (at c4329a0a: five
/// of them, twelve seconds each). Each asked `afresh` where so asked, as
/// [`Prober::answered`] asks it.
fn answered_beside_each_other(
    prober: &Prober,
    claims: &[&Claim],
    afresh: bool,
) -> Vec<Option<Answer>> {
    let planned = Lanes::of(claims);
    let mut answers: Vec<Option<Answer>> = vec![None; claims.len()];
    let ask = |index: usize| prober.answered(claims[index], afresh);
    asked_in_lanes(&ask, &planned.askers, &mut answers);
    std::thread::scope(|scope| {
        for network in &planned.flooded {
            scope.spawn(move || prober.made_known_on(network, (&run, &std::thread::sleep)));
        }
        asked_in_lanes(&ask, &planned.names, &mut answers);
    });
    for index in planned.rest {
        answers[index] = prober.answered(claims[index], afresh);
    }
    answers
}

/// How a round's claims are asked, by their indices: in the lanes of each
/// [`Asker`]; then the names asked for ([`named`]), each a lane of its own
/// -- each waits for the service that names the leases, and asks from a
/// client of its own -- beside which the client that holds a lease is made
/// known on every network a flood is sent on ([`flooded_on`]); and then the
/// rest, one by one.
#[derive(Debug, PartialEq, Eq)]
struct Lanes<'a> {
    askers: Vec<Vec<usize>>,
    names: Vec<Vec<usize>>,
    flooded: BTreeSet<&'a str>,
    rest: Vec<usize>,
}

impl<'a> Lanes<'a> {
    /// The lanes `claims` are asked in.
    fn of(claims: &[&'a Claim]) -> Self {
        let mut by_asker: BTreeMap<Asker<'a>, Vec<usize>> = BTreeMap::new();
        let (mut names, mut rest) = (Vec::new(), Vec::new());
        for (index, claim) in claims.iter().enumerate() {
            match asker(claim) {
                Some(asker) => by_asker.entry(asker).or_default().push(index),
                None if named(claim) => names.push(vec![index]),
                None => rest.push(index),
            }
        }
        Self {
            askers: by_asker.into_values().collect(),
            names,
            flooded: claims
                .iter()
                .filter_map(|claim| flooded_on(claim))
                .collect(),
            rest,
        }
    }
}

/// The claims at `lanes`' indices asked by `ask`, each lane's one after
/// another and the lanes beside each other, and each answer put at its
/// claim's index in `answers`. A lane that panicked is a panic of the
/// round's, as it was when the round asked on one thread.
fn asked_in_lanes(
    ask: &(impl Fn(usize) -> Option<Answer> + Sync),
    lanes: &[Vec<usize>],
    answers: &mut [Option<Answer>],
) {
    std::thread::scope(|scope| {
        let asking: Vec<_> = lanes
            .iter()
            .map(|indices| {
                scope.spawn(move || {
                    indices
                        .iter()
                        .map(|&index| (index, ask(index)))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for asked in asking {
            let asked = asked
                .join()
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
            for (index, answer) in asked {
                answers[index] = answer;
            }
        }
    });
}

/// Whether a claim asks for a name, as a client asks DHCP for one and then
/// the network's resolver -- a claim that takes the service that names the
/// leases its time, from hardware addresses its own (the configuration's
/// `ASKING`), and nothing of another claim's.
fn named(claim: &Claim) -> bool {
    matches!(claim.check, Check::NameRefused { .. })
}

/// The network a claim floods with discoveries, where it is one that does.
fn flooded_on(claim: &Claim) -> Option<&str> {
    match &claim.check {
        Check::DhcpFloodWithstood { network, .. } => Some(network),
        _ => None,
    }
}

/// Every claim handed to the prober asked, again while it fails and the
/// machine settles, a line each and a summary. The machine is given its
/// time from the end of the pass ([`settling`](crate::settling)): the scans
/// of every port take longer than the whole of it, and a claim asked as the
/// pass began was asked of a machine still coming up. Not the
/// operator's own tests, which this round would ask again while the machine
/// settles: each is asked once, on the line, when whoever runs both machines
/// has heard the machine answer for itself -- asked before, a test asked once
/// would be asked of a machine still coming up. Each claim asked `afresh`
/// in a round after the first: the machine may have been broken since the
/// prober took its lease, and what it hands out is asked of it again.
fn asked_round(prober: &Prober, claims: &[Claim], clock: &impl settling::Clock, afresh: bool) {
    // The machine as it is now, asked once for this pass.
    prober.unsettled();
    let asked: Vec<&Claim> = claims.iter().filter(|claim| !claim.operators()).collect();
    let mut answers: Vec<(&Claim, Answer)> = asked
        .iter()
        .copied()
        .zip(answered_beside_each_other(prober, &asked, afresh))
        .filter_map(|(claim, answer)| answer.map(|answer| (claim, answer)))
        .collect();
    // Each line said as soon as the claim's answer is final, so that whoever
    // watches sees every claim as it is answered.
    settling::settle(
        &mut answers,
        settling::PROBER_PAUSE,
        clock,
        |answer| {
            if matches!(answer, Answer::Failed(_)) {
                settling::Standing::Awaited
            } else {
                settling::Standing::Settled
            }
        },
        // Asked again of a machine that may have settled since.
        |claim| prober.answered_again(claim, afresh),
        |claim, answer| {
            println!(
                "{}",
                told(Speaker::Prober, &claim.id, &claim.origin, answer)
            );
        },
    );

    let failed = answers
        .iter()
        .filter(|(_, answer)| matches!(answer, Answer::Failed(_)))
        .count();
    println!(
        "TESTD probed summary {} answered, {failed} failed",
        answers.len() - failed
    );
}

/// What became of a disturbance's `gone` or `back`, as the prober says it:
/// the word and the service, and after a tab why nothing was done.
fn said_served(word: &str, service: Service, done: Result<usize, String>) -> String {
    let service = service.word();
    match done {
        Ok(0) => format!("TESTD probed {word} {service}\tthe prober serves none"),
        Ok(_) => format!("TESTD probed {word} {service}"),
        Err(why) => format!("TESTD probed {word} {service}\t{why}"),
    }
}

/// Where the prober is to stand, read from what it was `handed`: the sides
/// its wires stand it on, the world beyond its ways out, and the devices it
/// joins as -- or the first thing that could not be read, beginning with
/// the DHCP client's scripts that could not be written.
fn laid_out(handed: &Handed) -> Result<(Vec<Side>, world::Beyond, Vec<Device>), String> {
    handed.scripts.clone()?;
    let networks = networks(&handed.networks)?;
    let wires = wires(&handed.wires)?;
    let beyond = world(&handed.world)?;
    let mut sides = plan(&networks, &wires, &provided(&handed.provided)?)?;
    at_the_gateways(&mut sides, &beyond.gateways);
    let devices = devices(&handed.devices, &networks, &beyond.tunnels)?;
    Ok((sides, beyond, devices))
}

/// What the prober does with a `command` heard on its line, and the line
/// it says for it, where it says one: a round of its own of `claims` -- the
/// machine after something was done to it, `rounds` counted, its lines said
/// as they are answered, settled by `clock` -- the machine moved, a
/// disturbance's servers taken away or given back, or one claim asked
/// afresh: what the machine broke, asked while it is broken, and asked again
/// once it is mended (docs/boot/testd.md, "Asked on its line"). What is the
/// daemon's own to do on its line, it leaves alone.
fn heard(
    prober: &mut Prober,
    (claims, rounds): (&[Claim], &mut usize),
    command: crate::asked::Command,
    clock: &impl settling::Clock,
) -> Option<String> {
    let id = match command {
        crate::asked::Command::Round => {
            *rounds += 1;
            println!("TESTD probed round {rounds}");
            asked_round(prober, claims, clock, true);
            return None;
        }
        crate::asked::Command::At(network, address) => {
            return Some(match prober.moved(&network, address) {
                Ok(()) => format!("TESTD probed at {network} {address}"),
                Err(why) => format!("TESTD probed at {network} {address}\t{why}"),
            });
        }
        crate::asked::Command::Gone(service) => {
            return Some(said_served("gone", service, prober.served(service, false)));
        }
        crate::asked::Command::Back(service) => {
            return Some(said_served("back", service, prober.served(service, true)));
        }
        crate::asked::Command::Ask(id) => id,
        _ => return None,
    };
    // What the machine broke, or mended, since it was last asked.
    Some(
        match atomos_test_world::claim::by_id(claims, &id)
            .and_then(|claim| Some((claim, prober.answered_again(claim, true)?)))
        {
            Some((claim, answer)) => told(Speaker::Prober, &claim.id, &claim.origin, &answer),
            None => told(
                Speaker::Prober,
                &id,
                "-",
                &Answer::Failed("not asked: no claim of the prober's".to_owned()),
            ),
        },
    )
}

/// Stand on the wires and answer every claim that is asked from a network,
/// printing each answer as the daemon prints its own, after `probed` -- and
/// then stay there, the world the machine asks, until stopped: asked again on
/// its line, where it has one ([`heard`]). False where it could not stand on
/// them.
pub(crate) fn run_handed(handed: &Handed) -> bool {
    let (mut claims, _) = atomos_test_world::claim::read(&handed.claims);
    atomos_test_world::claim::leave_out(&mut claims, &handed.left_out);
    let secrets = (
        handed.clock.as_str(),
        handed.authority.as_str(),
        handed.provider.as_str(),
        handed.logins.as_str(),
        handed.hub.as_str(),
    );
    let prober = laid_out(handed)
        .and_then(|(sides, beyond, devices)| Prober::up(sides, &claims, &beyond, secrets, devices));
    let mut prober = match prober {
        Ok(prober) => prober,
        Err(why) => {
            println!("TESTD probed nothing\t{why}");
            return false;
        }
    };

    if handed.unasked {
        println!("TESTD probed summary 0 answered, 0 failed");
    } else {
        asked_round(&prober, &claims, &settling::Monotonic, false);
    }
    let mut rounds = 1;
    crate::asked::serve(|command| {
        let said = heard(
            &mut prober,
            (&claims, &mut rounds),
            command,
            &settling::Monotonic,
        );
        if let Some(said) = said {
            println!("{said}");
        }
    });
    // And then it stays the world, whatever it was handed: the machine on
    // the other end of its wires still asks it for names, an address and the
    // time once the prober's own answers are given -- while its claims
    // settle, while a breaking run breaks and mends them, and with no claims
    // at all, for a machine booted to break what it claims (Q-239). It
    // serves what it serves until it is stopped; what it found is in its
    // summary above.
    loop {
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};

    use atomos_port::Port;
    use atomos_test_world::answer::Answer;

    use super::layout::{networks, plan};
    use super::{Asked, Internet, Prober, Wire, asked_round, dhcp, read_handed};
    use crate::settling::tests::Moved;
    use crate::settling::{Clock, SETTLING};

    #[test]
    fn a_device_is_never_printed_with_its_private_half() {
        // Requirement: a private key is never printed (decision 0156, §5d
        // rule 48). Technique: error guessing on Debug; oracle: everything
        // but the private half is printed.
        let device = super::Device {
            network: "office".to_owned(),
            name: "laptop".to_owned(),
            own: Ipv4Addr::new(10, 9, 0, 2),
            target: Ipv4Addr::new(10, 9, 0, 1),
            private: "cHJpdmF0ZSBoYWxm".to_owned(),
            server: "gw.example.net".to_owned(),
            port: 51820,
            allowed: vec!["10.9.0.0/24".to_owned()],
        };
        let printed = format!("{device:?}");
        assert_eq!(
            printed,
            "Device { network: \"office\", name: \"laptop\", own: 10.9.0.2, target: 10.9.0.1, \
             server: \"gw.example.net\", port: 51820, allowed: [\"10.9.0.0/24\"], .. }"
        );
    }

    /// A prober standing on no wire, handed no provider: what it answers it
    /// answers from what it holds, asking nothing of a network.
    pub(super) fn standing_nowhere() -> Prober {
        Prober {
            sides: Vec::new(),
            targets: BTreeMap::new(),
            others: BTreeMap::new(),
            own: BTreeMap::new(),
            leased: BTreeMap::new(),
            settled: std::sync::Mutex::default(),
            narrowed: BTreeMap::new(),
            absent: BTreeMap::new(),
            running: Vec::new(),
            served: Vec::new(),
            instance_root: None,
            joined: Err("no device handed".to_owned()),
            provided: Err("no provider handed".to_owned()),
            logins: BTreeMap::new(),
        }
    }

    #[test]
    fn a_claim_failing_in_the_probers_round_is_asked_again_for_the_window_after_its_pass() {
        // The provider's record fails on every ask, as no provider was
        // handed: the round asks it again for the whole window, counted from
        // the end of its pass -- the clock moves only by the round's pauses.
        let (claims, _) = atomos_test_world::claim::read(
            "provider:kept/example.org\t4\tprovider:-\tkept\texample.org\n\
             system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n",
        );
        let clock = Moved::new();
        let started = clock.now();
        asked_round(&standing_nowhere(), &claims, &clock, false);
        assert_eq!(clock.now() - started, SETTLING);
    }

    #[test]
    fn a_machine_that_never_arrived_on_a_network_is_asked_nothing_there() {
        // The machine at its fixed address on the lab, beside the prober,
        // never answered for it there (H1): what is asked of it there says
        // so -- that nothing answers, of a machine that is not there, is no
        // answer -- and what is asked of it elsewhere is asked.
        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
        let mut prober = standing(sides);
        let machine = Ipv4Addr::new(192, 168, 10, 1);
        prober.targets.insert("private".to_owned(), machine);
        prober
            .targets
            .insert("lab".to_owned(), Ipv4Addr::new(10, 9, 0, 20));
        assert_eq!(
            prober.approach("private", "private").map(|(_, at)| at),
            Ok(machine)
        );
        prober.absent.insert(
            "lab".to_owned(),
            "the machine was not there at 10.9.0.20 on lab".to_owned(),
        );
        assert_eq!(
            prober.approach("private", "lab").map(|(_, at)| at),
            Err("the machine was not there at 10.9.0.20 on lab".to_owned())
        );
        assert_eq!(
            prober.approach("private", "private").map(|(_, at)| at),
            Ok(machine)
        );
    }

    #[test]
    fn a_round_after_the_first_asks_dhcp_afresh() {
        // The machine handed the prober its lease, and the first round
        // answers DHCP from it: held at once. A round after it asks the
        // machine again, which may have been broken since -- here nothing
        // hands an address, as no wire is up, and the claim is asked again
        // for the whole window.
        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
        let mut prober = standing(sides);
        let machine = Ipv4Addr::new(192, 168, 10, 1);
        prober.targets.insert("private".to_owned(), machine);
        prober.leased.insert(
            "private".to_owned(),
            dhcp::Lease {
                server: Some(machine),
                domain: None,
            },
        );
        let (claims, _) = atomos_test_world::claim::read(
            "firewall:dhcp\t4\tfirewall:-\tport-open\tprivate\tudp/67\tprivate\n",
        );
        for (afresh, waited) in [(false, std::time::Duration::ZERO), (true, SETTLING)] {
            let clock = Moved::new();
            let started = clock.now();
            asked_round(&prober, &claims, &clock, afresh);
            assert_eq!(clock.now() - started, waited, "afresh: {afresh}");
        }
    }

    #[test]
    fn a_probers_round_with_nothing_failing_is_not_drawn_out() {
        // A claim the prober does not ask, and an operator's own test, which
        // is asked on the line: nothing fails, nothing is waited for.
        let (claims, _) = atomos_test_world::claim::read(
            "system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n\
             tests:reach\t4\ttests:1\tkept\texample.org\n",
        );
        let clock = Moved::new();
        let started = clock.now();
        asked_round(&standing_nowhere(), &claims, &clock, true);
        assert_eq!(clock.now(), started);
    }

    /// The networks of a router that joins the world by DHCP and runs one
    /// network, as its test image carries them.
    pub(super) const ROUTER: &str = "uplink\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n\
        private\tprovider\t192.168.10.1/24\t10\t-\t192.168.10.100-192.168.10.200\ttrunk\ttagged\t-\t-\n\
        dmz\tprovider\t172.16.0.1/28\t20\t-\t-\tpci-0000:00:12.0\tuntagged\t-\t-\n\
        office\tconsumer\t10.20.0.5/16\t-\t-\t-\t-\t-\t-\t-\n\
        isp\tconsumer\tpppoe\t7\t-\t-\t-\t-\t-\t-\n";

    #[test]
    fn what_each_network_asks_is_asked_beside_the_others_and_said_in_order() {
        // Ports and echoes of the machine itself, asked as a client on a
        // wire asks them, each wire's one at a time, and the scans one
        // network at a time beside them; the names asked for, each beside
        // all the others, and the client a flood is sent beside made known
        // beside them; routes, whose limits are shared,
        // DHCP, whose client takes the wire's address, and everything else
        // after, one by one -- and every answer in its claim's place, as one
        // by one would have put it.
        use super::Asker::{Client, Scanner};
        let prober = standing(Vec::new());
        let claim = |kind: &str, fields: &[&str]| {
            crate::tests::claimed(&format!("{kind}/{}", fields.join("/")), kind, fields)
        };
        let claims = [
            (
                claim("port-closed", &["office", "tcp/22", "office"]),
                Some(Client("office")),
            ),
            (
                claim("port-open", &["lab", "udp/123", "office"]),
                Some(Client("lab")),
            ),
            (claim("port-open", &["office", "udp/67", "office"]), None),
            (
                claim("port-open", &["lab", "udp/67", "office"]),
                Some(Client("lab")),
            ),
            (
                claim("echo-unanswered", &["external"]),
                Some(Client("external")),
            ),
            (claim("no-route", &["lab", "external"]), None),
            (claim("routes", &["office", "external"]), None),
            (claim("forwards-port", &["office", "lab", "udp/53"]), None),
            (claim("forwards-port", &["office", "lab", "tcp/80"]), None),
            (
                claim("exposed", &["lab", "office", "tcp/22"]),
                Some(Scanner),
            ),
            (claim("exposed", &["office", "office", "-"]), Some(Scanner)),
            (claim("ssh-audited", &["office", "office"]), None),
            (claim("synproxied", &["office", "tcp/443", "7"]), None),
            (claim("window-scaled", &["office", "tcp/443", "7"]), None),
            (claim("unspoofed", &["office", "lab", "tcp/443"]), None),
            (claim("bogon-refused", &["office", "tcp/443"]), None),
            (claim("answered-afar", &["office", "tcp/443"]), None),
            (
                claim(
                    "name-refused",
                    &["office", "wpad.example.org", "02:00:00:00:4e:02"],
                ),
                None,
            ),
            (
                claim(
                    "name-held",
                    &[
                        "lab",
                        "atomos-prober.example.org",
                        "02:00:00:00:4e:01",
                        "02:00:00:00:4e:02",
                    ],
                ),
                None,
            ),
            (
                claim(
                    "name-refused",
                    &["office", "mail.example.org", "02:00:00:00:4e:03"],
                ),
                None,
            ),
            (claim("dhcp-flood-withstood", &["office", "made-up"]), None),
        ];
        for (claim, asker) in &claims {
            assert_eq!(super::asker(claim), *asker, "{}", claim.id);
        }
        let asked: Vec<&atomos_test_world::claim::Claim> =
            claims.iter().map(|(claim, _)| claim).collect();
        // Each asker's a lane; each name a lane of its own, two of one
        // network's too (stage 3 at c4329a0a: a network's names one after
        // another, fifteen seconds each); the network a flood is sent on,
        // whose client is made known beside them; and the rest.
        assert_eq!(
            super::Lanes::of(&asked),
            super::Lanes {
                askers: vec![vec![4], vec![1, 3], vec![0], vec![9, 10]],
                names: vec![vec![17], vec![18], vec![19]],
                flooded: std::collections::BTreeSet::from(["office"]),
                rest: vec![2, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 20],
            }
        );
        for afresh in [false, true] {
            let one_by_one: Vec<_> = asked
                .iter()
                .map(|claim| prober.answered(claim, afresh))
                .collect();
            assert_eq!(
                super::answered_beside_each_other(&prober, &asked, afresh),
                one_by_one
            );
        }
    }

    /// A prober on `sides` that has started nothing.
    pub(super) fn standing(sides: Vec<super::Side>) -> super::Prober {
        super::Prober {
            sides,
            targets: std::collections::BTreeMap::new(),
            others: std::collections::BTreeMap::new(),
            own: std::collections::BTreeMap::new(),
            leased: std::collections::BTreeMap::new(),
            settled: std::sync::Mutex::default(),
            narrowed: std::collections::BTreeMap::new(),
            absent: std::collections::BTreeMap::new(),
            running: Vec::new(),
            served: Vec::new(),
            instance_root: None,
            joined: Ok(Vec::new()),
            provided: Err("none".to_owned()),
            logins: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn a_name_asked_for_is_asked_on_the_network_the_claim_names_from_its_addresses() {
        // Both kinds read as the prober's: the name refused from the one
        // address it names, the name held from the first of two -- asked on
        // the network named, where no wire is, and so not asked.
        let prober = standing(Vec::new());
        for (kind, fields) in [
            (
                "name-refused",
                &["lan", "wpad.example.org", "02:00:00:00:4e:02"][..],
            ),
            (
                "name-held",
                &[
                    "lan",
                    "atomos-prober.example.org",
                    "02:00:00:00:4e:01",
                    "02:00:00:00:4e:02",
                ][..],
            ),
        ] {
            let claim = crate::tests::claimed(kind, kind, fields);
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{kind}"
            );
        }
    }

    #[test]
    fn each_kind_the_prober_asks_from_a_network_where_no_wire_is_is_not_asked() {
        // Technique: equivalence partitioning, a claim of each kind the
        // prober asks of a network; oracle: on a prober standing on no wire,
        // each is answered "not asked" and why, never held -- and the network
        // it is asked from is the one its claim names first.
        let prober = standing(Vec::new());
        for (kind, fields) in [
            ("no-route", &["lan", "wan", "tcp/80"][..]),
            ("echoed", &["lan", "wan"][..]),
            ("not-echoed", &["lan", "wan"][..]),
            ("joined", &["lan", "laptop"][..]),
            ("logs-in", &["lan", "admin"][..]),
            (
                "tls-audited",
                &["lan", "ntp.example", "lan", "4460", "nts"][..],
            ),
            ("answers-for", &["lan", "192.0.2.9"][..]),
            ("resolves", &["lan", "lan", "gw.example", "plain"][..]),
            (
                "http",
                &["lan", "lan", "https://wiki.example/", "200", "10"][..],
            ),
            ("tls", &["lan", "lan", "wiki.example", "443"][..]),
            ("clocked", &["lan", "lan"][..]),
            ("leased", &["lan", "any"][..]),
            ("apart", &["lan"][..]),
            ("encrypted", &["lan", "lan", "tcp/8443"][..]),
            ("latency", &["lan", "lan", "tcp/443", "5"][..]),
            ("audited", &["lan", "lan", "ssh"][..]),
        ] {
            let claim = crate::tests::claimed(kind, kind, fields);
            let answer = prober.answered(&claim, false);
            assert!(
                matches!(&answer, Some(Answer::Failed(why)) if why.starts_with("not asked: ")),
                "{kind}: {answer:?}"
            );
            assert_eq!(super::asked_from(&claim.check), Some("lan"), "{kind}");
        }
        // What the machine answers for itself is not the prober's to ask.
        let own = crate::tests::claimed("system:hostname", "file-equals", &["/etc/hostname", "gw"]);
        assert_eq!(prober.answered(&own, false), None);
        assert_eq!(super::asked_from(&own.check), None);
    }

    #[test]
    fn a_flood_is_asked_in_the_manner_its_claim_writes_and_no_other() {
        // Asked on a network where no wire is, a flood in a manner it knows
        // is not asked for want of the wire; one in a manner it does not know
        // is no claim: its line is not read.
        let prober = standing(Vec::new());
        let flood = |manner: &str| {
            crate::tests::claimed(
                "ingress:dhcp_flood/lan",
                "dhcp-flood-withstood",
                &["lan", manner],
            )
        };
        for manner in ["made-up", "spoofed-source", "double-tagged"] {
            assert_eq!(
                prober.answered(&flood(manner), false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{manner}"
            );
        }
        let why = crate::tests::read(
            "ingress:dhcp_flood/lan",
            "dhcp-flood-withstood",
            &["lan", "triple-tagged"],
        )
        .expect_err("no manner of flood");
        assert!(
            why.ends_with(
                "\"triple-tagged\" is not `made-up`, `spoofed-source` or `double-tagged`, which \
                 a `dhcp-flood-withstood` claim has there"
            ),
            "{why}"
        );
    }

    #[test]
    fn a_server_a_disturbance_takes_away_is_stopped_and_started_again_as_it_was() {
        // `sleep` standing in for a server: taken away, it is not left
        // running; given back, it is started again with what it was started
        // with -- a DHCP server's leases among it. The other service's are
        // another disturbance's.
        use crate::asked::Service;
        let mut prober = standing(Vec::new());
        prober
            .serving(Service::Dhcp, &["sleep", "60"])
            .expect("started");
        prober
            .serving(Service::Dns, &["sleep", "61"])
            .expect("started");
        let first = prober.served[0].running.as_ref().expect("running").id();
        assert_eq!(prober.served(Service::Dhcp, false), Ok(1));
        assert!(prober.served[0].running.is_none());
        assert!(
            !std::path::Path::new(&format!("/proc/{first}")).exists(),
            "the server is gone, not left running"
        );
        assert!(prober.served[1].running.is_some());
        assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
        let again = prober.served[0].running.as_ref().expect("running").id();
        assert_ne!(again, first);
        assert_eq!(prober.served[0].argv, ["sleep", "60"]);
        // Given back while there, it is left as it is.
        assert_eq!(prober.served(Service::Dhcp, true), Ok(1));
        assert_eq!(
            prober.served[0].running.as_ref().expect("running").id(),
            again
        );
    }

    #[test]
    fn a_session_dialled_again_moves_the_machine_where_the_world_asks_it() {
        // A provider hands a session dialled again the next address: the
        // world asks the machine there from then on, and on the public
        // network the provider's record is held to it. Only an address a
        // provider hands out moves; the world's own DHCP server hands the
        // same one again.
        let networks = networks(ROUTER).expect("read");
        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let mut sides = plan(&networks, &[wire("uplink"), wire("isp")], &[]).expect("planned");
        sides[1].network.internet = Internet::Exposed;
        let dialled = Ipv4Addr::new(203, 0, 113, 2);
        let mut prober = standing(sides);
        prober.targets.insert("isp".to_owned(), dialled);
        prober.provided = Ok((std::path::PathBuf::from("/nonexistent"), dialled));
        let next = Ipv4Addr::new(203, 0, 113, 3);
        prober.moved("isp", next).expect("moved");
        assert_eq!(prober.sides[1].target(), Some(next));
        assert_eq!(prober.targets.get("isp"), Some(&next));
        assert!(
            matches!(&prober.provided, Ok((_, at)) if *at == next),
            "the provider's record is held to the new address"
        );
        let why = prober.moved("uplink", next).expect_err("refused");
        assert!(why.contains("not one a provider hands it"), "{why}");
        assert_eq!(
            prober.sides[0].target(),
            Some(Ipv4Addr::new(198, 18, 0, 10))
        );
        assert!(prober.moved("nowhere", next).is_err());
    }

    #[test]
    fn what_is_asked_is_said_as_a_claim_writes_it_and_an_echo_as_icmp() {
        // Equivalence classes: a TCP port, a UDP port, the echo; oracle: the
        // words a failure names them by.
        assert_eq!(Asked::Port(Port::tcp(443)).to_string(), "tcp/443");
        assert_eq!(Asked::Port(Port::udp(5060)).to_string(), "udp/5060");
        assert_eq!(Asked::Echo.to_string(), "icmp");
    }

    #[test]
    fn what_was_handed_is_read_and_the_dhcp_client_s_scripts_written_only_then() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let (from, run) = (
            temporary.path().join("handed"),
            temporary.path().join("run"),
        );
        let hand = |name: &str, contents: &str| {
            std::fs::create_dir_all(from.join(name)).expect("an entry");
            std::fs::write(from.join(name).join("raw"), contents).expect("handed");
        };
        hand("claims", "the claims");
        hand("networks", "the networks");
        // Without its wires nothing was handed, and nothing is written.
        assert!(read_handed(&from, &run).is_none());
        assert!(!run.exists(), "no scripts for a machine handed nothing");
        hand("wires", "the wires");
        hand("logins", "a login");
        hand("unasked", "");
        let handed = read_handed(&from, &run).expect("handed");
        assert_eq!(
            (
                handed.claims.as_str(),
                handed.networks.as_str(),
                handed.wires.as_str()
            ),
            ("the claims", "the networks", "the wires")
        );
        assert_eq!(handed.logins, "a login");
        assert_eq!((handed.world.as_str(), handed.unasked), ("", true));
        // A login's key is never printed with the rest (§5d rule 48).
        let printed = format!("{handed:?}");
        assert!(
            printed.contains("\"the claims\"") && !printed.contains("a login"),
            "{printed}"
        );
        assert_eq!(handed.scripts, Ok(()));
        assert!(run.join("bound").is_file() && run.join("handed.sh").is_file());
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober runs itself again in a namespace (Q-144), and a refusal says what was refused
    /// (§6).
    ///
    /// The cases: the kernel's answer, one whose bytes are no UTF-8, and its refusal.
    ///
    /// Decided by: the path as the kernel gives it, byte for byte; the refusal after what was
    /// asked.
    #[test]
    fn this_daemon_is_found_where_the_kernel_says_it_is_or_why_not_is_said() {
        use std::os::unix::ffi::OsStrExt as _;

        assert_eq!(
            super::this_program(Ok(PathBuf::from("/usr/lib/atomos/atomos-testd"))),
            Ok(PathBuf::from("/usr/lib/atomos/atomos-testd"))
        );
        let unworded = std::ffi::OsStr::from_bytes(b"/usr/lib/atomos-\xff/atomos-testd");
        assert_eq!(
            super::this_program(Ok(PathBuf::from(unworded)))
                .expect("found")
                .as_os_str()
                .as_bytes(),
            b"/usr/lib/atomos-\xff/atomos-testd"
        );
        assert_eq!(
            super::this_program(Err(std::io::Error::from(std::io::ErrorKind::NotFound))),
            Err("where this daemon is: entity not found".to_owned())
        );
    }

    /// Technique: partition -- the loopback card, which every Linux
    /// machine's /sys/class/net lists. Oracle: specification -- the kernel
    /// gives `lo` the hardware address of all zeroes (netdevice(7)).
    ///
    /// A card is found by its hardware address where the kernel lists the
    /// machine's cards.
    #[test]
    fn the_loopback_card_is_found_by_its_address_among_the_machine_s_cards() {
        assert_eq!(super::card("00:00:00:00:00:00"), Ok("lo".to_owned()));
    }

    /// Technique: fault-injection -- a prober handed claims, networks and
    /// wires whose DHCP client's scripts could not be written. Oracle:
    /// specification -- `run_handed` is false, which the daemon's exit
    /// says, and it stands on no wire.
    ///
    /// A prober that cannot stand on its wires says so and is no pass.
    #[test]
    fn a_prober_that_cannot_stand_on_its_wires_is_false() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let from = scratch.path().join("handed");
        for name in ["claims", "networks", "wires"] {
            std::fs::create_dir_all(from.join(name)).expect("an entry");
            std::fs::write(from.join(name).join("raw"), "").expect("its raw file");
        }
        let in_the_way = scratch.path().join("run");
        std::fs::write(&in_the_way, "").expect("a file where the scripts' directory is to be");
        let handed = read_handed(&from, &in_the_way).expect("handed something");
        assert!(handed.scripts.is_err());
        assert!(!super::run_handed(&handed));
    }

    /// Technique: partition -- a path whose bytes are UTF-8 and one whose
    /// bytes are not. Oracle: specification -- the same bytes as text, or a
    /// refusal that names the path.
    ///
    /// A program is given its path exactly, or not at all: a byte that is
    /// no UTF-8 is never replaced, which would name another program.
    #[test]
    fn a_path_is_an_argument_byte_for_byte_or_is_refused() {
        use std::os::unix::ffi::OsStrExt as _;

        assert_eq!(
            super::as_argument(Path::new("/usr/lib/atomos/atomos-testd")),
            Ok("/usr/lib/atomos/atomos-testd".to_owned())
        );
        let unworded = Path::new(std::ffi::OsStr::from_bytes(
            b"/usr/lib/atomos-\xff/atomos-testd",
        ));
        assert_eq!(
            super::as_argument(unworded),
            Err(format!(
                "{}: the path is not UTF-8, so no command can be given it",
                unworded.display()
            ))
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober stands on the card its wire names by its hardware address
    /// (docs/boot/testd.md, the wires).
    ///
    /// The cases: the card there in another case, a card with no address, no such card, no
    /// listing.
    ///
    /// Decided by: sysfs's layout, a directory a card with its `address` file.
    #[test]
    fn a_card_is_named_by_its_hardware_address_in_either_case() {
        let cards = tempfile::tempdir().expect("a directory of the test's own");
        let card = |name: &str, address: Option<&str>| {
            std::fs::create_dir_all(cards.path().join(name)).expect("a card");
            if let Some(address) = address {
                std::fs::write(cards.path().join(name).join("address"), address)
                    .expect("its address");
            }
        };
        card("lo", Some("00:00:00:00:00:00\n"));
        card("enp0s4", Some("52:54:00:aa:00:01\n"));
        card("bonding_masters", None);
        assert_eq!(
            super::card_in(cards.path(), "52:54:00:AA:00:01"),
            Ok("enp0s4".to_owned())
        );
        assert_eq!(
            super::card_in(cards.path(), "52:54:00:aa:00:02"),
            Err("no card has the hardware address 52:54:00:aa:00:02".to_owned())
        );
        let why = super::card_in(&cards.path().join("absent"), "52:54:00:aa:00:01")
            .expect_err("no listing");
        assert!(why.ends_with("(os error 2)"), "{why}");
    }

    /// The prober's side on `name`, in the namespace `namespace`: how it
    /// stands there and how the machine is addressed.
    fn side(
        name: &str,
        namespace: &str,
        stand: super::Stand,
        address: super::Address,
    ) -> super::Side {
        super::Side {
            network: super::Network {
                name: name.to_owned(),
                provider: false,
                address,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: namespace.to_owned(),
            stand,
            named: None,
            another: None,
        }
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A network the prober does not stand on is asked nothing (docs/planning/the-prober.md).
    ///
    /// The cases: the stand and the machine's address.
    ///
    /// Decided by: a static address is known before anything runs, and its network routed; one
    /// not stood on and one handed out by another are neither.
    #[test]
    fn a_side_not_stood_on_has_no_target_and_no_network_to_route() {
        let fixed = super::Address::Static {
            address: Ipv4Addr::new(10, 20, 0, 5),
            prefix: 16,
        };
        let not = side("lab", "lab", super::Stand::Not("no wire is on it"), fixed);
        assert_eq!((not.target(), not.subnet()), (None, None));
        let client = side("lab", "lab", super::Stand::Client, fixed);
        assert_eq!(
            (client.target(), client.subnet()),
            (
                Some(Ipv4Addr::new(10, 20, 0, 5)),
                Some("10.20.0.0/16".to_owned())
            )
        );
        let leased = side("lab", "lab", super::Stand::Client, super::Address::Dhcp);
        assert_eq!((leased.target(), leased.subnet()), (None, None));
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// A claim asked from a network the prober cannot stand on answers why (§6).
    ///
    /// The cases: the side not stood on.
    ///
    /// Decided by: the network's name and the reason the plan gave.
    #[test]
    fn a_network_not_stood_on_says_why_before_anything_is_asked_there() {
        let mut prober = standing(vec![side(
            "lab",
            "lab",
            super::Stand::Not("its card is tagged and no VLAN is named"),
            super::Address::Dhcp,
        )]);
        prober
            .targets
            .insert("lab".to_owned(), Ipv4Addr::new(10, 9, 0, 20));
        assert_eq!(
            prober.approach("lab", "lab").map(|(_, at)| at),
            Err("lab: its card is tagged and no VLAN is named".to_owned())
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A provider's next address moves the machine where the world asks it, and the provider's
    /// record and the devices' tunnels only where the internet reaches in (Q-135, Q-159).
    ///
    /// The cases: inward or exposed; a provider kept or none; a device joined.
    ///
    /// Decided by: what each moved holds after.
    #[test]
    fn a_session_dialled_again_on_an_inward_network_moves_only_the_machine() {
        let beyond = super::Stand::Beyond {
            own: Ipv4Addr::new(203, 0, 113, 254),
            target: Ipv4Addr::new(203, 0, 113, 2),
        };
        let next = Ipv4Addr::new(203, 0, 113, 3);
        let mut inward = standing(vec![side("isp", "isp", beyond, super::Address::Pppoe)]);
        inward.sides[0].network.internet = Internet::Outbound;
        let kept = std::path::PathBuf::from("/nonexistent");
        inward.provided = Ok((kept.clone(), Ipv4Addr::new(203, 0, 113, 2)));
        assert_eq!(inward.moved("isp", next), Ok(()));
        assert_eq!(inward.sides[0].target(), Some(next));
        assert_eq!(
            inward.provided,
            Ok((kept, Ipv4Addr::new(203, 0, 113, 2))),
            "the record is not the inward network's"
        );
        // Exposed, with no provider kept: nothing to hold to it.
        let mut exposed = standing(vec![side("isp", "isp", beyond, super::Address::Pppoe)]);
        exposed.sides[0].network.internet = Internet::Exposed;
        assert_eq!(exposed.moved("isp", next), Ok(()));
        assert_eq!(exposed.provided, Err("none".to_owned()));
        // And with no device joined as, for want of its file: no tunnel
        // to tell.
        let mut alone = standing(vec![side("isp", "isp", beyond, super::Address::Pppoe)]);
        alone.sides[0].network.internet = Internet::Exposed;
        alone.joined = Err("no device handed".to_owned());
        assert_eq!(alone.moved("isp", next), Ok(()));
        assert_eq!(alone.targets.get("isp"), Some(&next));
        // A device joined from the internet sends to the new address: its
        // endpoint moves, and its tunnel is told -- here in a namespace
        // that is not there, which says so.
        exposed.joined = Ok(vec![super::Joined {
            namespace: "atomos-no-such-device".to_owned(),
            interface: "wg0".to_owned(),
            endpoint: "203.0.113.3:51820".to_owned(),
            device: super::Device {
                network: "isp".to_owned(),
                name: "laptop".to_owned(),
                own: Ipv4Addr::new(10, 99, 0, 2),
                target: Ipv4Addr::new(10, 99, 0, 1),
                private: "cHJpdmF0ZSBoYWxm".to_owned(),
                server: "c2VydmVyIGhhbGY=".to_owned(),
                port: 51820,
                allowed: vec!["10.99.0.0/24".to_owned()],
            },
        }]);
        let further = Ipv4Addr::new(203, 0, 113, 4);
        let why = exposed.moved("isp", further).expect_err("no namespace");
        assert!(why.starts_with("ip "), "{why}");
        assert!(
            matches!(&exposed.joined, Ok(joined) if joined[0].endpoint == "203.0.113.4:51820"),
            "{:?}",
            exposed.joined
        );
    }

    /// Technique: fault-injection. Oracle: specification.
    ///
    /// A lane that panicked is a panic of the round's, as when the round asked on one thread.
    ///
    /// The cases: one lane of two panics.
    ///
    /// Decided by: the panic comes back with its payload; lanes that end put each answer at its
    /// claim's index.
    #[test]
    fn a_lane_that_panics_is_a_panic_of_the_round_with_what_it_said() {
        let mut answers = vec![None, None, None];
        super::asked_in_lanes(
            &|index| Some(Answer::Failed(format!("asked {index}"))),
            &[vec![2, 0], vec![1]],
            &mut answers,
        );
        assert_eq!(
            answers,
            [0, 1, 2].map(|index| Some(Answer::Failed(format!("asked {index}"))))
        );
        let panicked = std::panic::catch_unwind(|| {
            let mut answers = vec![None, None];
            super::asked_in_lanes(
                &|index| {
                    assert!(index == 0, "the lane of claim {index} broke");
                    None
                },
                &[vec![0], vec![1]],
                &mut answers,
            );
        })
        .expect_err("the round panics");
        assert_eq!(
            panicked.downcast_ref::<String>().map(String::as_str),
            Some("the lane of claim 1 broke")
        );
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// What a disturbance did is said on the line (docs/boot/testd.md, "Asked on its line").
    ///
    /// The cases: none served, some, a refusal.
    ///
    /// Decided by: the document's words.
    #[test]
    fn a_disturbance_s_servers_are_said_gone_or_back_or_why_not() {
        use crate::asked::Service;
        assert_eq!(
            super::said_served("gone", Service::Dhcp, Ok(0)),
            "TESTD probed gone dhcp\tthe prober serves none"
        );
        assert_eq!(
            super::said_served("back", Service::Dns, Ok(2)),
            "TESTD probed back dns"
        );
        assert_eq!(
            super::said_served("back", Service::Dhcp, Err("refused".to_owned())),
            "TESTD probed back dhcp\trefused"
        );
    }

    /// Technique: partition. Oracle: relation.
    ///
    /// A prober that cannot stand on its wires says why and asks nothing (docs/boot/testd.md).
    ///
    /// The cases: each part of what was handed unread in turn, and all of it read.
    ///
    /// Decided by: the plan of the networks' own reader.
    #[test]
    fn what_was_handed_lays_out_the_sides_or_says_the_first_thing_unread() {
        let handed = |networks: &str, wires: &str, world: &str| super::Handed {
            claims: String::new(),
            networks: networks.to_owned(),
            world: world.to_owned(),
            wires: wires.to_owned(),
            clock: String::new(),
            authority: String::new(),
            devices: String::new(),
            provider: String::new(),
            hub: String::new(),
            logins: String::new(),
            left_out: String::new(),
            provided: String::new(),
            unasked: false,
            scripts: Ok(()),
        };
        let wire = "private\t52:54:00:00:00:01\tuntagged\n";
        let (sides, beyond, devices) =
            super::laid_out(&handed(ROUTER, wire, "clock\t10.0.0.123\n")).expect("laid out");
        assert_eq!(
            sides,
            plan(
                &networks(ROUTER).expect("read"),
                &[Wire {
                    network: "private".to_owned(),
                    mac: "52:54:00:00:00:01".to_owned(),
                    tagged: false,
                }],
                &[]
            )
            .expect("planned")
        );
        assert_eq!(beyond.clocks, ["10.0.0.123"]);
        assert_eq!(devices, Vec::new(), "no device handed");
        let mut unwritten = handed(ROUTER, wire, "");
        unwritten.scripts = Err("the scripts were not written".to_owned());
        assert_eq!(
            super::laid_out(&unwritten).map(drop),
            Err("the scripts were not written".to_owned())
        );
        for (networks, wires, world) in [
            ("uplink\tconsumer\n", wire, ""),
            (ROUTER, "private\t52:54:00:00:00:01\n", ""),
            (ROUTER, wire, "time\t10.0.0.1\n"),
        ] {
            assert!(
                super::laid_out(&handed(networks, wires, world)).is_err(),
                "{networks:?} {wires:?} {world:?}"
            );
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The prober asked on its line asks a round, moves the machine, takes a disturbance's
    /// servers away and back, and asks one claim afresh, each said on the line
    /// (docs/boot/testd.md, "Asked on its line").
    ///
    /// The cases: one command of each kind and one that is the daemon's own.
    ///
    /// Decided by: the document's words, and the report's line as `told` writes it.
    #[test]
    fn what_the_prober_hears_on_its_line_is_done_and_said_as_the_document_has_it() {
        use atomos_test_world::answer::{Speaker, told};

        use crate::asked::{Command, Service};

        let mut prober = standing(Vec::new());
        let claims = [crate::tests::claimed(
            "network:apart/lan",
            "apart",
            &["lan"],
        )];
        let clock = Moved::new();
        let mut rounds = 1;
        let mut heard =
            |command| super::heard(&mut prober, (&claims, &mut rounds), command, &clock);
        assert_eq!(heard(Command::Round), None);
        assert_eq!(
            heard(Command::At("isp".to_owned(), Ipv4Addr::new(203, 0, 113, 3))),
            Some("TESTD probed at isp 203.0.113.3\tthe prober stands on no network isp".to_owned())
        );
        assert_eq!(
            heard(Command::Gone(Service::Dns)),
            Some("TESTD probed gone dns\tthe prober serves none".to_owned())
        );
        assert_eq!(
            heard(Command::Back(Service::Dhcp)),
            Some("TESTD probed back dhcp\tthe prober serves none".to_owned())
        );
        assert_eq!(
            heard(Command::Ask("network:apart/lan".to_owned())),
            Some(told(
                Speaker::Prober,
                "network:apart/lan",
                "tests:1",
                &Answer::Failed("not asked: no wire is on lan".to_owned())
            ))
        );
        assert_eq!(
            heard(Command::Ask("system:hostname".to_owned())),
            Some(told(
                Speaker::Prober,
                "system:hostname",
                "-",
                &Answer::Failed("not asked: no claim of the prober's".to_owned())
            ))
        );
        assert_eq!(heard(Command::Full), None);
        assert_eq!(rounds, 2, "the round was counted");
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// A session dialled again is said on the line at its new address (docs/boot/testd.md).
    ///
    /// The cases: a provider's network the prober stands beyond.
    ///
    /// Decided by: the document's words.
    #[test]
    fn a_moved_machine_is_said_at_its_new_address_on_the_line() {
        let beyond = super::Stand::Beyond {
            own: Ipv4Addr::new(203, 0, 113, 254),
            target: Ipv4Addr::new(203, 0, 113, 2),
        };
        let mut prober = standing(vec![side("isp", "isp", beyond, super::Address::Pppoe)]);
        let mut rounds = 1;
        assert_eq!(
            super::heard(
                &mut prober,
                (&[], &mut rounds),
                crate::asked::Command::At("isp".to_owned(), Ipv4Addr::new(203, 0, 113, 3)),
                &Moved::new(),
            ),
            Some("TESTD probed at isp 203.0.113.3".to_owned())
        );
    }
}
