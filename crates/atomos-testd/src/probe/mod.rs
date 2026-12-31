// SPDX-License-Identifier: Apache-2.0

//! The prober: the daemon on the machine at the other end of every wire
//! (Q-144, [the prober](../../../../docs/planning/the-prober.md)).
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

pub(crate) mod alone;
pub(crate) mod announcing;
mod arrival;
mod audits;
mod beside;
pub(crate) mod clock;
pub(crate) mod crossing;
mod dhcp;
pub(crate) mod forged;
mod hardware;
mod layout;
pub(crate) mod lookup;
mod names;
pub(crate) mod pages;
mod ports;
pub(crate) mod ppp;
mod provider;
mod questions;
pub(crate) mod reflect;
mod speaking;
mod ssh;
mod standing;
pub(crate) mod starvation;
pub(crate) mod timing;
mod tls;
mod tunnels;
mod world;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use self::crossing::answering;
use self::forged::source_port;
use self::layout::{at_the_gateways, network_of, networks, plan, provided, wires};
use self::lookup::resolved;
use self::provider::kept;
use self::tunnels::devices;
use self::world::world;
use crate::answer::{Answer, Running, output_within, start, talk_to};
use crate::asked::Service;
use crate::claim::Claim;
use crate::settling;
use crate::taken::Timed;

pub(crate) use self::world::{CERTIFICATE, KEY};

/// The probe's pause, handed to what asks again after a while
/// ([`dhcp::SYSTEM`]) so that its tests run without one.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe's pause: the router let name a lease, and its resolver asked again a \
              second later, neither of which the router says to the prober"
)]
const PAUSE: fn(Duration) = std::thread::sleep;

/// Where QEMU's firmware configuration device puts what it is given.
const HANDED: &str = concat!(
    "/sys/firmware/qemu_fw_cfg/by_name/opt/",
    atomos_namespace::reverse_domain!()
);

/// Where the prober keeps what it writes while it runs.
const RUN: &str = "/run/atomos-probe";

/// The port a listener answers on in every namespace, for the question of
/// whether traffic crosses at all: the echo port, which nothing on either
/// machine serves.
const CROSSING: &str = "tcp/7";

/// What [`Prober::crossing`] sends for an echo rather than a connection: the
/// one way through the machine that is no port.
const ECHO: &str = "icmp";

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
    /// What the prober writes as this was read -- before the daemon has a
    /// thread that forks (§5d rule 36): the DHCP client's scripts and the
    /// world's zone ([`written_into`]) -- or why it was not.
    pub(crate) written: Result<(), String>,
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
            .field("written", &self.written)
            .finish_non_exhaustive()
    }
}

/// What the prober was handed, if it was handed anything -- each file
/// packed, as the test hands it ([`atomos_test_handed`]). The world
/// may be left out, by a machine that expects nothing of it.
///
/// # Errors
///
/// A file handed that is not the whole of a packed text, said by its name.
pub(crate) fn handed() -> Result<Option<Handed>, atomos_test_handed::Unhanded> {
    // The device's driver is a module the kernel loads when it finds the
    // device; where nothing loaded it yet, asking costs nothing, and on a
    // machine without the device it finds nothing.
    if !Path::new(HANDED).exists() {
        let _ = output_within(&["modprobe", "qemu_fw_cfg"], PATIENCE);
    }
    read_handed(Path::new(HANDED), Path::new(RUN))
}

/// Whether the prober asked, by `run`, what it was `handed`: true where it
/// was handed nothing, which makes no prober; and false, said into
/// `transcript` as the prober's `probed nothing`, where a file it was
/// handed does not unpack.
pub(crate) fn probed(
    handed: Result<Option<Handed>, atomos_test_handed::Unhanded>,
    run: impl FnOnce(&Handed) -> bool,
    transcript: &crate::transcript::Transcript,
) -> bool {
    match handed {
        Ok(handed) => handed.is_none_or(|handed| run(&handed)),
        Err(why) => {
            transcript.say(&format!(
                "TESTD probed nothing\t{}",
                atomos_error::said(&why)
            ));
            false
        }
    }
}

/// What was handed in `from`, an entry a directory with its `raw` file as
/// QEMU's firmware configuration shows it, each unpacked -- and, where it
/// was handed anything, what the prober writes into `run` ([`written_into`]).
/// A file not handed is none; one handed that does not unpack is the error.
fn read_handed(from: &Path, run: &Path) -> Result<Option<Handed>, atomos_test_handed::Unhanded> {
    let read = |name: &str| {
        std::fs::read(from.join(name).join("raw"))
            .ok()
            .map(|bytes| atomos_test_handed::unpacked(name, &bytes))
            .transpose()
    };
    let (Some(claims), Some(networks), Some(wires)) =
        (read("claims")?, read("networks")?, read("wires")?)
    else {
        return Ok(None);
    };
    Ok(Some(Handed {
        claims,
        networks,
        world: read("world")?.unwrap_or_default(),
        wires,
        clock: read("clock")?.unwrap_or_default(),
        authority: read("authority")?.unwrap_or_default(),
        devices: read("devices")?.unwrap_or_default(),
        provider: read("provider")?.unwrap_or_default(),
        logins: read("logins")?.unwrap_or_default(),
        left_out: read("left-out")?.unwrap_or_default(),
        provided: read("provided")?.unwrap_or_default(),
        unasked: read("unasked")?.is_some(),
        written: written_into(run, read("zone")?.as_deref()),
    }))
}

/// What the prober writes into `run` as it reads what it was handed: the
/// DHCP client's scripts, and the world's zone where it was handed one,
/// unpacked -- the resolvers it starts serve the zone from a file
/// ([`world::zone`]).
fn written_into(run: &Path, zone: Option<&str>) -> Result<(), String> {
    dhcp::scripts(run)?;
    let path = run.join(world::ZONE);
    zone.map_or(Ok(()), |zone| {
        std::fs::write(&path, zone)
            .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))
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
    narrowed: BTreeMap<(String, String), String>,
    /// Each network the machine was not there on when the prober stood
    /// there and waited for it ([`arrival`]), or handed the prober no
    /// address on ([`Prober::leased_by`]), and why: every claim asked of it
    /// there, or from there, answers so.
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
    /// Each prefix a tunnel of the machine carries, as its world says: what
    /// the DHCP servers aim their routes at where a disturbance has them
    /// answer as a hostile server would ([`Prober::leasing`]).
    tunnelled: Vec<atomos_ip_address::Prefix>,
    /// The machine it runs on, read for what its host took of each ask.
    watch: crate::taken::Watch,
}

/// How long the machine is given to renew its lease from a DHCP server
/// started again ([`Prober::leasing`]): a lease, a minute, renewed at half
/// of it -- and its renewal asked again once, as a client asks a server
/// that did not answer -- and as long again.
const RENEWED: Duration = Duration::from_mins(2);

/// Until `running`, a DHCP server, says it acknowledged a lease
/// (`crate::dhcp::ACKNOWLEDGED`), `patience` at most: read from its
/// standard output by a thread of its own, which reads on to its end so
/// that the server is never held up by a full pipe.
///
/// # Errors
///
/// Where it says none in time, or has no standard output to say it on.
fn renewed(running: &mut Running, patience: Duration) -> Result<(), String> {
    use std::io::BufRead as _;

    let output = running
        .output()
        .ok_or("the DHCP server has no standard output to say it acknowledged a lease on")?;
    let (told, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(output)
            .lines()
            .map_while(Result::ok)
        {
            if line.starts_with(crate::dhcp::ACKNOWLEDGED) {
                let _ = told.send(line);
            }
        }
    });
    heard.recv_timeout(patience).map(drop).map_err(|_| {
        format!(
            "the machine renewed no lease from the DHCP server within {} s",
            patience.as_secs()
        )
    })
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

/// The command line of this daemon run inside `namespace` again, at
/// `program`: its command, and the command's words.
pub(crate) fn again(
    namespace: &str,
    program: &str,
    (command, words): (&str, &[&str]),
) -> Vec<String> {
    ["ip", "netns", "exec", namespace, program, command]
        .into_iter()
        .chain(words.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// This daemon, as the program a namespace runs to serve DHCP or to listen.
pub(crate) fn itself() -> Result<String, String> {
    std::env::current_exe()
        .map(|path| path.to_string_lossy().into_owned())
        .map_err(|error| format!("where this daemon is: {}", atomos_error::said(&error)))
}

/// The name the kernel gives the card with this hardware address.
fn card(mac: &str) -> Result<String, String> {
    let cards = std::fs::read_dir("/sys/class/net").map_err(|error| atomos_error::said(&error))?;
    for card in cards.flatten() {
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

    /// Every DHCP server started again answering with `routes` beside its
    /// router -- or with none, as it was -- and waited for until the
    /// machine renewed its lease from it, [`RENEWED`] at most: how many
    /// there are. What the machine's tunnels carry, a hostile server on
    /// the way out aims at (attack-r7-1, `TunnelVision`).
    fn leasing(&mut self, routes: Option<&crate::dhcp::Routes>) -> Result<usize, String> {
        let mut count = 0;
        for served in self
            .served
            .iter_mut()
            .filter(|served| served.service == Service::Dhcp)
        {
            count += 1;
            let at = served
                .argv
                .iter()
                .position(|word| word == "serve-dhcp")
                .ok_or("a DHCP server started as no `serve-dhcp`")?;
            // The device, its own address, the address it hands out, the
            // prefix and the file it writes the address to; then its routes.
            served.argv.truncate(at + 6);
            served
                .argv
                .extend(routes.into_iter().flat_map(crate::dhcp::Routes::written));
            // The one before gone first: its port is the next one's.
            served.running = None;
            let argv: Vec<&str> = served.argv.iter().map(String::as_str).collect();
            let mut running = talk_to(&argv)?;
            renewed(&mut running, RENEWED)?;
            served.running = Some(running);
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
        // Where the machine is absent -- not there, or it handed the prober
        // no address -- nothing is asked from there either: neither of the
        // machine on that network nor through it.
        if let Some(why) = self.absent.get(network) {
            return Err(why.clone());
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
    /// prober learnt of DHCP on the network the claim is asked from -- its
    /// first field, as every claim that asks DHCP has it -- is forgotten
    /// first ([`Prober::unsettled_on`]), and the claim asked as
    /// [`Prober::answered`] asks it. What other networks answered stands:
    /// each claim asked again of them forgets theirs in turn.
    fn answered_again(&self, claim: &Claim, afresh: bool) -> Option<(Answer, Timed)> {
        self.unsettled_on(claim.fields.first().map_or("", String::as_str));
        self.answered_timed(claim, afresh)
    }

    /// [`Prober::answered`], how long asking it took and what the prober's
    /// host took meanwhile ([`crate::taken`]).
    fn answered_timed(&self, claim: &Claim, afresh: bool) -> Option<(Answer, Timed)> {
        let (answer, timed) = self.watch.timed(|| self.answered(claim, afresh));
        Some((answer?, timed))
    }

    /// The network `claim` is asked from: its first field, as every claim of
    /// the prober's but `kept` names it -- where the prober stands on a
    /// network of that name.
    fn asked_from<'c>(&self, claim: &'c Claim) -> Option<&'c str> {
        claim
            .fields
            .first()
            .map(String::as_str)
            .filter(|network| claim.kind != "kept" && self.side(network).is_some())
    }

    /// A `tls` claim's horizon asked one second past the last instant its
    /// certificate lasts ([`tls::When::Beyond`]), where it must fail -- or,
    /// for a claim with no horizon, why it is not asked so.
    fn asked_beyond(&self, claim: &Claim) -> Answer {
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        match (claim.kind.as_str(), &fields[..]) {
            ("tls", [network, on, name, port, seconds]) => self.certified(
                (*network, *on),
                (*name, *port),
                Some((*seconds, tls::When::Beyond)),
                true,
            ),
            _ => Answer::Failed("not asked: no horizon of a certificate to ask beyond".to_owned()),
        }
    }

    /// The answer to one claim, if it is one of the prober's -- asked
    /// `afresh` where it would otherwise be answered from what the prober
    /// learnt standing on the wires: whether the machine hands it an
    /// address, which a machine broken since may no longer do.
    fn answered(&self, claim: &Claim, afresh: bool) -> Option<Answer> {
        let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        Some(match (claim.kind.as_str(), &fields[..]) {
            (kind @ ("port-open" | "port-closed"), [network, port, on]) => {
                self.approached((network, on), port, kind == "port-open", afresh)
            }
            // An echo to the machine's own address on the network it is sent
            // from (Q-255).
            (kind @ ("echo-answered" | "echo-unanswered"), [network]) => {
                self.approached((network, network), ECHO, kind == "echo-answered", afresh)
            }
            // Every IP protocol, scanned at the machine's address on the
            // network asked from.
            ("protocols", [network, wanted]) => {
                self.protocols_answered(network, wanted, &ports::scanning)
            }
            // A signed name, asked with DNSSEC's records wanted.
            ("authenticated", [network, on, name, kind]) => {
                self.authenticated((network, on), (name, kind), &run)
            }
            // Names nobody asked before, whose questions to the world the
            // world's resolver notes.
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the \
                          firewall's limit on one client's questions to the resolver let fill \
                          again between bursts, which the machine says to nobody"
            )]
            ("unpredictable", [network, on, zone, asked, ports]) => self.unpredictable(
                (network, on),
                (zone, asked, ports),
                (&run, &std::thread::sleep),
                (&questions::nonce(SystemTime::now()), Path::new(RUN)),
            ),
            // A route: on a port it lets through, or the echo port.
            ("routes", [from, to]) => {
                let crossed = self
                    .narrowed
                    .get(&((*from).to_owned(), (*to).to_owned()))
                    .map_or(CROSSING, String::as_str);
                self.crossing(from, to, crossed, true)
            }
            // Nothing crosses at all -- tried on the echo port, which no
            // route open to some ports carries -- or not on this port.
            ("no-route", [from, to]) => self.crossing(from, to, CROSSING, false),
            // The SSH server, audited or asked how it identifies itself, each
            // by this daemon again, a pause after it for the connection it
            // took (`ssh_asked`).
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the client's share of the SSH server's connection limit let refill, of which the server's limiter says nothing"
            )]
            (kind @ ("ssh-audited" | "ssh-identified"), [network, on]) => {
                self.ssh_asked(kind, (network, on), (&output_within, &std::thread::sleep))
            }
            (kind @ ("joined" | "joined-out"), [network, name]) => {
                self.as_device(network, name, kind == "joined-out")
            }
            ("logs-in", [network, account]) => {
                self.as_the_operator(network, account, &output_within)
            }
            ("greets", [network, account, greeting]) => {
                self.as_a_person((network, account), greeting, &crate::answer::talk_to)
            }
            ("kept", [domain]) => match &self.provided {
                Ok((directory, target)) => kept(directory, domain, *target),
                Err(why) => unasked(why.clone()),
            },
            ("tls-audited", [network, name, on, port, how @ "nts", excepted]) => {
                self.as_an_auditor((network, on), name, port, (how, excepted))
            }
            // A neighbour, asked for on the wire: answered by the machine,
            // or by nobody that is the machine.
            (kind @ ("answers-for" | "answers-not-for"), [network, address]) => {
                match self.approach(network, network) {
                    Ok((side, own)) => {
                        answering(&side.namespace, own, address, kind == "answers-for")
                    }
                    Err(why) => unasked(why),
                }
            }
            // A handshake from a forged source, and a flood of them, and an
            // honest one below the SYN proxy's threshold: each SYN of the
            // prober's own from a port of its own, a new one each time it is
            // asked.
            ("synproxied", [network, port, scale]) => self.synproxied(network, port, scale, &run),
            ("window-scaled", [network, port, scale]) => {
                self.window_scaled(network, port, scale, (&run, source_port(SystemTime::now())))
            }
            ("unspoofed", [network, posed, port]) => self.unspoofed(
                (network, posed),
                port,
                (&run, source_port(SystemTime::now())),
            ),
            ("bogon-refused", [network, port]) => {
                self.bogon_refused(network, port, (&run, source_port(SystemTime::now())))
            }
            ("answered-afar", [network, port]) => {
                self.answered_afar(network, port, (&run, source_port(SystemTime::now())))
            }
            // A client kept apart reaching the machine, as Windows and macOS
            // take a neighbour's answer (Q-492).
            ("reached-apart", [network, port]) => self.reached_apart(network, port, &run),
            ("no-route" | "forwards-port", [from, to, written]) => {
                self.crossing(from, to, written, claim.kind == "forwards-port")
            }
            _ => return self.tested(&claim.kind, &fields, afresh),
        })
    }

    /// Whether `network` withstood the flood `manner` names, or not asked
    /// where it names none.
    fn flooded(&self, network: &str, manner: &str) -> Answer {
        match atomos_testd::values::Flood::read(manner) {
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the \
                          flood let run its first second, which the machine does not say to the \
                          prober"
            )]
            Some(flood) => self.flood_withstood(
                (network, flood),
                (&run, &std::thread::sleep),
                atomos_syscall_process::random::Source,
            ),
            None => Answer::Failed(format!("not asked: {manner:?} is no manner of flood")),
        }
    }

    /// The answer to one of the kinds only the operator's tests ask
    /// (Q-186), if it is one: an echo, a name, a page, a certificate, the
    /// time and an address -- each, but the echo, turned round by its
    /// kind's other name. What a machine broken since may no longer do
    /// asked `afresh`, as [`Prober::answered`] asks it.
    fn tested(&self, kind: &str, fields: &[&str], afresh: bool) -> Option<Answer> {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let (asked, should) = match kind.strip_suffix("-not") {
            Some(asked) => (asked, false),
            None => (kind, true),
        };
        Some(match (asked, fields) {
            // An echo, which crosses by a rule of its own.
            (kind @ ("echoed" | "not-echoed"), [from, to]) => {
                self.crossing(from, to, ECHO, kind == "echoed")
            }
            ("resolves", [network, on, name, address, how @ ("dnssec" | "plain")]) => {
                match self.approach(network, on) {
                    Ok((from, resolver)) => resolved(
                        (&from.namespace, network),
                        resolver,
                        name,
                        (
                            Some(*address).filter(|address| *address != "-"),
                            *how == "dnssec",
                        ),
                        should,
                    ),
                    Err(why) => unasked(why),
                }
            }
            (kind @ ("http" | "http-node"), _) => return self.page_asked(kind, fields, should),
            ("tls", [network, on, name, port, horizon @ ..]) if horizon.len() <= 1 => self
                .certified(
                    (network, on),
                    (name, port),
                    horizon.first().map(|seconds| (*seconds, tls::When::Now)),
                    should,
                ),
            ("nts-time", [network, name, port]) if should => {
                self.served_over_nts((network, name, port), &|| self.roots(), &run)
            }
            (kind @ ("clocked" | "not-clocked"), [network, on]) => {
                self.timed(network, on, kind == "clocked")
            }
            (kind @ ("leased" | "not-leased"), [network, within]) => {
                self.handed(network, within, kind == "leased")
            }
            ("apart", [network]) => self.apart(network),
            ("dhcp-flood-withstood", [network, manner]) => self.flooded(network, manner),
            ("dhcp-alone", [from, served]) => self.heard_alone((from, served), &run),
            (kind @ ("name-refused" | "name-held" | "names-reloaded"), _) => {
                return self.name_asked(kind, fields, dhcp::SYSTEM);
            }
            ("exposed", [network, on, ports]) => self.scanned((network, on), ports, should, afresh),
            ("encrypted", [network, on, port]) => self.spoken((network, on), port, should),
            ("latency", [network, on, port, within]) => {
                self.waited((network, on), port, within, should)
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the client's share of the SSH server's connection limit let refill after an SSH audit, of which the server's limiter says nothing"
            )]
            ("audited", [network, on, target]) => self.audited_by(
                (network, on),
                (target, should),
                (&output_within, &std::thread::sleep),
            ),
            // What the machine's reflector passes between two networks, its
            // devices labelled anew each time it is asked.
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the listener let join its group before the first announcement, and a device let announce itself into the flood, neither of which the machine says to the prober"
            )]
            ("reflected", [protocol, announcer, listener, seen, unseen]) => self.reflected(
                (protocol, announcer, listener),
                (seen, unseen),
                (&run, &std::thread::sleep),
                &reflect::asking(SystemTime::now()),
            ),
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the listener let join its group before the first announcement, and a device let announce itself into the flood, neither of which the machine says to the prober"
            )]
            ("reflected-under-flood", [announcer, listener, port]) => self.reflected_under_flood(
                (announcer, listener),
                port,
                (&run, &std::thread::sleep),
                &reflect::asking(SystemTime::now()),
            ),
            _ => return None,
        })
    }

    /// A page's claim (`http`, `http-node`), from its `fields`: asked with
    /// its method and its content, and held to its status and its text or
    /// its node -- or `None` where the fields are none of its lines.
    fn page_asked(&self, kind: &str, fields: &[&str], should: bool) -> Option<Answer> {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        let [
            network,
            on,
            url,
            status,
            seconds,
            method,
            media_type,
            from,
            content,
            held @ ..,
        ] = fields
        else {
            return None;
        };
        let held = match (kind, held) {
            ("http", []) => pages::Held::Status,
            ("http", [text]) => pages::Held::Text(text),
            ("http-node", [path, value @ ..]) if value.len() <= 1 => {
                match atomos_jsonpath::Query::read(path) {
                    Ok(query) => pages::Held::Node {
                        query,
                        value: value.first().copied(),
                    },
                    Err(refusal) => {
                        return Some(unasked(format!(
                            "{path:?} is no JSONPath query: {}",
                            atomos_error::said(&refusal)
                        )));
                    }
                }
            }
            _ => return None,
        };
        let file = pages::body_file();
        let body = match carried((media_type, from, content), &file) {
            // A request whose content the claims were handed without --
            // tested from an image rather than from its configuration --
            // is not asked: it is said among what nobody asked.
            Ok(Carried::Uncarried) => return None,
            Ok(Carried::Nothing) => None,
            Ok(Carried::Body(media_type, file)) => Some((media_type, file)),
            Err(why) => return Some(unasked(why)),
        };
        let requested = pages::Requested { method, body };
        Some(self.browsed(
            (network, on),
            url,
            &requested,
            (status, seconds, &held),
            should,
            &output_within,
        ))
    }
}

/// What a page's request carries, as its claim's line says it.
#[derive(Debug, PartialEq, Eq)]
enum Carried<'a> {
    /// No content: the method alone.
    Nothing,
    /// Content of the media type, written to the file for curl to read.
    Body(&'a str, &'a Path),
    /// Content read from a file of the configuration's, which the claims
    /// were handed without: `atomos test` fills it in only where it has the
    /// configuration (docs/boot/testd.md).
    Uncarried,
}

/// The content a page's request carries, from its claim's fields -- its
/// media type, the file it is read from and its bytes in base64, each `-`
/// where it carries none -- written to `file` for curl to read; and why it
/// cannot be asked where the fields contradict each other or the bytes are
/// no base64.
fn carried<'a>(
    (media_type, from, content): (&'a str, &str, &str),
    file: &'a Path,
) -> Result<Carried<'a>, String> {
    match (media_type, from, content) {
        ("-", "-", "-") => Ok(Carried::Nothing),
        ("-", _, _) | (_, "-", _) => {
            Err("a request's content with no media type or no file it is read from".to_owned())
        }
        (_, _, "-") => Ok(Carried::Uncarried),
        (media_type, _, content) => {
            let bytes = atomos_cryptography::base64::decode(content)
                .map_err(|_| "the request's content is no base64".to_owned())?;
            std::fs::write(file, bytes).map_err(|error| {
                format!("writing {}: {}", file.display(), atomos_error::said(&error))
            })?;
            Ok(Carried::Body(media_type, file))
        }
    }
}

/// A port as a claim writes it -- `tcp/443`, `udp/5060` -- as its protocol
/// and its number.
fn port(written: &str) -> Option<(&str, u16)> {
    let (protocol, number) = written.split_once('/')?;
    if !matches!(protocol, "tcp" | "udp") {
        return None;
    }
    Some((protocol, number.parse().ok()?))
}

/// Who asks a claim beside the others, if anybody does: a client on a
/// network's wire asking the machine itself -- a port, an echo -- one thing
/// at a time as one client asks; or the scanner, which scans every port and
/// every IP protocol of each network one scan at a time, as one scan
/// already sends all a machine is sent at once.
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
    match (claim.kind.as_str(), claim.fields.as_slice()) {
        ("exposed", [_, _, _]) | ("protocols", [_, _]) => Some(Asker::Scanner),
        ("port-open" | "port-closed", [network, port, on])
            if !(port == "udp/67" && network == on) =>
        {
            Some(Asker::Client(network))
        }
        ("echo-answered" | "echo-unanswered", [network]) => Some(Asker::Client(network)),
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
/// of every round). Each asked `afresh` where so asked, as
/// [`Prober::answered`] asks it.
fn answered_beside_each_other(
    prober: &Prober,
    claims: &[&Claim],
    afresh: bool,
) -> Vec<Option<(Answer, Timed)>> {
    let planned = Lanes::of(claims);
    let mut answers: Vec<Option<(Answer, Timed)>> = vec![None; claims.len()];
    asked_in_lanes(prober, claims, afresh, &planned.askers, &mut answers);
    asked_in_lanes(prober, claims, afresh, &planned.names, &mut answers);
    for index in planned.rest {
        answers[index] = prober.answered_timed(claims[index], afresh);
    }
    answers
}

/// How a round's claims are asked, by their indices: in the lanes of each
/// [`Asker`]; then the names asked for ([`named`]), each a lane of its own
/// -- each waits for the service that names the leases, and asks from a
/// client of its own; and then the rest, one by one.
#[derive(Debug, PartialEq, Eq)]
struct Lanes {
    askers: Vec<Vec<usize>>,
    names: Vec<Vec<usize>>,
    rest: Vec<usize>,
}

impl Lanes {
    /// The lanes `claims` are asked in.
    fn of<'a>(claims: &[&'a Claim]) -> Self {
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
            rest,
        }
    }
}

/// The claims at `lanes`' indices asked, each lane's one after another and
/// the lanes beside each other, and each answer put at its claim's index in
/// `answers`. A lane that panicked is a panic of the round's, as it was when
/// the round asked on one thread.
fn asked_in_lanes(
    prober: &Prober,
    claims: &[&Claim],
    afresh: bool,
    lanes: &[Vec<usize>],
    answers: &mut [Option<(Answer, Timed)>],
) {
    std::thread::scope(|scope| {
        let asking: Vec<_> = lanes
            .iter()
            .map(|indices| {
                scope.spawn(move || {
                    indices
                        .iter()
                        .map(|&index| (index, prober.answered_timed(claims[index], afresh)))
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
    matches!(
        (claim.kind.as_str(), claim.fields.as_slice()),
        ("name-refused" | "names-reloaded", [_, _, _]) | ("name-held", [_, _, _, _])
    )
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
fn asked_round(
    prober: &Prober,
    claims: &[Claim],
    clock: &impl atomos_monotonic::Clock,
    afresh: bool,
    transcript: &crate::transcript::Transcript,
) {
    // The machine as it is now, asked once for this pass.
    prober.unsettled();
    let asked: Vec<&Claim> = claims.iter().filter(|claim| !claim.operators()).collect();
    let timed = answered_beside_each_other(prober, &asked, afresh);
    // How long each claim's last asking took, and what the prober's host
    // took meanwhile, which its line says.
    let took: std::cell::RefCell<BTreeMap<&str, Timed>> = std::cell::RefCell::new(
        asked
            .iter()
            .zip(&timed)
            .filter_map(|(claim, timed)| Some((claim.id.as_str(), timed.as_ref()?.1.clone())))
            .collect(),
    );
    let mut answers: Vec<(&Claim, Answer)> = asked
        .iter()
        .copied()
        .zip(timed)
        .filter_map(|(claim, timed)| timed.map(|(answer, _)| (claim, answer)))
        .collect();
    // Each line said as soon as the claim's answer is final, so that whoever
    // watches sees every claim as it is answered.
    settling::settle(
        &mut answers,
        settling::PROBER_PAUSE,
        clock,
        |answer| {
            if answer.fails() {
                settling::Standing::Awaited
            } else {
                settling::Standing::Settled
            }
        },
        // Asked again of a machine that may have settled since.
        |claim| {
            let (answer, again) = prober.answered_again(claim, afresh)?;
            took.borrow_mut().insert(claim.id.as_str(), again);
            Some(answer)
        },
        |claim, answer| {
            let took = took.borrow().get(claim.id.as_str()).cloned();
            said_probed(prober, claim, answer, &took.unwrap_or_default(), transcript);
        },
    );

    let failed = answers.iter().filter(|(_, answer)| answer.fails()).count();
    transcript.say(&format!(
        "TESTD probed summary {} answered, {failed} failed",
        answers.len() - failed
    ));
}

/// The prober's answer to `claim`, asking it having taken `took`, said on
/// its line with the network it was asked from -- after the prober's own
/// state in each namespace it stands in, where the claim failed asked from
/// a network ([`beside`]) -- said into `transcript`.
fn said_probed(
    prober: &Prober,
    claim: &Claim,
    answer: &Answer,
    took: &Timed,
    transcript: &crate::transcript::Transcript,
) {
    for line in probed_lines(
        prober,
        claim,
        (answer, took, crate::answer::now()),
        beside::run,
    ) {
        transcript.say(&line);
    }
}

/// What the prober says of `claim`, its answer, how long asking it took and
/// what its host took meanwhile, and when it was given: the answer's line,
/// after the prober's own state, read by `run`, where the claim failed
/// asked from a network.
fn probed_lines(
    prober: &Prober,
    claim: &Claim,
    (answer, took, at): (&Answer, &Timed, u64),
    run: impl Fn(&[&str]) -> Result<String, String>,
) -> Vec<String> {
    let from = prober.asked_from(claim);
    let mut lines = if answer.fails() && from.is_some() {
        beside::said(prober.sides.iter().map(|side| side.namespace.as_str()), run)
    } else {
        Vec::new()
    };
    lines.push(answer.line(
        atomos_test_world::answer::Speaker::Prober,
        claim,
        (from, took.took, at),
        &took.hosted,
    ));
    lines
}

/// What became of a disturbance's `gone` or `back`: the word and the
/// service, and after a tab why nothing was done, said into `transcript`.
fn said_served(
    word: &str,
    service: Service,
    done: Result<usize, String>,
    transcript: &crate::transcript::Transcript,
) {
    let service = service.word();
    match done {
        Ok(0) => transcript.say(&format!(
            "TESTD probed {word} {service}\tthe prober serves none"
        )),
        Ok(_) => transcript.say(&format!("TESTD probed {word} {service}")),
        Err(why) => transcript.say(&format!("TESTD probed {word} {service}\t{why}")),
    }
}

/// What became of a disturbance's `lease`: the prober's leases from now
/// on carry `carrier`'s routes, aimed past the tunnels it stands for, or
/// none; said into `transcript` with the carrier's word, and after a tab
/// why nothing was done.
fn said_leased(
    prober: &mut Prober,
    carrier: Option<crate::dhcp::Carrier>,
    transcript: &crate::transcript::Transcript,
) {
    let routes = carrier.map(|carrier| crate::dhcp::Routes::aimed(carrier, &prober.tunnelled));
    let word = carrier.map_or(atomos_test_world::answer::PLAIN, crate::dhcp::Carrier::word);
    match prober.leasing(routes.as_ref()) {
        Ok(0) => transcript.say(&format!(
            "TESTD probed lease {word}\tthe prober serves no DHCP"
        )),
        Ok(_) => transcript.say(&format!("TESTD probed lease {word}")),
        Err(why) => transcript.say(&format!("TESTD probed lease {word}\t{why}")),
    }
}

/// The claims handed, the claims file's `contents`: every one, which the
/// prober stands ready for -- it listens on each port a route is let
/// through on, and crosses a route narrowed to ports on one of them,
/// whichever of the route's claims the run asks -- and those it asks,
/// without the ones the run left out, `left_out` (Q-187). A route whose
/// ports were left out is crossed on a port it lets through all the same,
/// never on the echo port it drops.
fn stood_for_and_asked(contents: &str, left_out: &str) -> (Vec<Claim>, Vec<Claim>) {
    let (every, _) = crate::claim::read(contents);
    let mut asked = every.clone();
    crate::claim::leave_out(&mut asked, left_out);
    (every, asked)
}

/// Stand on the wires and answer every claim that is asked from a network,
/// printing each answer as the daemon prints its own, after `probed` -- and
/// then stay there, the world the machine asks, until stopped: asked again on
/// its line, where it has one. False where it could not stand on them. Each
/// line said into `transcript`.
pub(crate) fn run_handed(handed: &Handed, transcript: &crate::transcript::Transcript) -> bool {
    let (every, claims) = stood_for_and_asked(&handed.claims, &handed.left_out);
    let prober = handed
        .written
        .clone()
        .and_then(|()| networks(&handed.networks))
        .and_then(|networks| Ok((networks, wires(&handed.wires)?, world(&handed.world)?)))
        .and_then(|(networks, wires, beyond)| {
            let mut sides = plan(&networks, &wires, &provided(&handed.provided)?)?;
            at_the_gateways(&mut sides, &beyond.gateways);
            Ok((networks, sides, beyond))
        })
        .and_then(|(networks, sides, beyond)| {
            let devices = devices(&handed.devices, &networks, &beyond.tunnels)?;
            Prober::up(
                sides,
                &every,
                &beyond,
                (
                    &handed.clock,
                    &handed.authority,
                    &handed.provider,
                    &handed.logins,
                ),
                devices,
                transcript,
            )
        });
    let mut prober = match prober {
        Ok(prober) => prober,
        Err(why) => {
            transcript.say(&format!("TESTD probed nothing\t{why}"));
            return false;
        }
    };

    if handed.unasked {
        transcript.say("TESTD probed summary 0 answered, 0 failed");
    } else {
        asked_round(
            &prober,
            &claims,
            &atomos_monotonic::Monotonic,
            false,
            transcript,
        );
    }
    // Asked on its line, where it has one: a round of its own -- the machine
    // after something was done to it -- and one claim at a time, once each
    // and afresh: what the machine broke, asked while it is broken, and
    // asked again once it is mended (docs/boot/testd.md, "Asked on its
    // line").
    let mut rounds = 1;
    crate::asked::serve(None, |command| {
        let (id, when) = match command {
            crate::asked::Command::Round => {
                rounds += 1;
                transcript.say(&format!("TESTD probed round {rounds}"));
                asked_round(
                    &prober,
                    &claims,
                    &atomos_monotonic::Monotonic,
                    true,
                    transcript,
                );
                return;
            }
            crate::asked::Command::At(network, address) => {
                match prober.moved(&network, address) {
                    Ok(()) => {
                        transcript.say(&format!("TESTD probed at {network} {address}"));
                    }
                    Err(why) => {
                        transcript.say(&format!("TESTD probed at {network} {address}\t{why}"));
                    }
                }
                return;
            }
            crate::asked::Command::Gone(service) => {
                said_served("gone", service, prober.served(service, false), transcript);
                return;
            }
            crate::asked::Command::Back(service) => {
                said_served("back", service, prober.served(service, true), transcript);
                return;
            }
            crate::asked::Command::Lease(carrier) => {
                said_leased(&mut prober, carrier, transcript);
                return;
            }
            crate::asked::Command::Ask(id) => (id, tls::When::Now),
            crate::asked::Command::Beyond(id) => (id, tls::When::Beyond),
            _ => return,
        };
        transcript.say(&said_again(&prober, &claims, &id, when));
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

/// What the prober says of the claim `id` of `claims`, asked once more
/// and afresh on its line: what the machine broke, or mended, since it was
/// last asked -- or, [`tls::When::Beyond`], a certificate's horizon judged
/// one second past the last instant it lasts, as the breaking run asks it
/// (`beyond <id>`), where only a `tls` claim with a horizon is asked.
fn said_again(prober: &Prober, claims: &[Claim], id: &str, when: tls::When) -> String {
    let answered = crate::claim::by_id(claims, id).and_then(|claim| {
        let answer = match when {
            tls::When::Now => prober.answered_again(claim, true),
            tls::When::Beyond => Some(prober.watch.timed(|| prober.asked_beyond(claim))),
        };
        Some((claim, answer?))
    });
    match answered {
        Some((claim, (answer, took))) => answer.line(
            atomos_test_world::answer::Speaker::Prober,
            claim,
            (prober.asked_from(claim), took.took, crate::answer::now()),
            &took.hosted,
        ),
        None => atomos_test_world::answer::Answer {
            reason: "not asked: no claim of the prober's".to_owned(),
            at: Some(crate::answer::now()),
            ..atomos_test_world::answer::Answer::new(
                atomos_test_world::answer::Speaker::Prober,
                atomos_test_world::answer::Verdict::Failed,
                id,
                "-",
            )
        }
        .written(),
    }
}

/// What `source` hears within `within`, read once it is readable: the
/// error where reading fails, and `TIMEDOUT` where nothing came -- the one
/// wait of a probe for one message from a descriptor it reads.
pub(crate) fn heard_within(
    source: impl std::os::fd::AsFd,
    within: Duration,
) -> Result<Vec<u8>, atomos_syscall_process::Errno> {
    use atomos_syscall::event::{PollFd, PollFlags, poll};

    let mut ready = [PollFd::new(&source, PollFlags::IN)];
    let within = atomos_syscall::time::Timespec::from(within);
    if poll(&mut ready, Some(&within))? == 0 {
        return Err(atomos_syscall_process::Errno::TIMEDOUT);
    }
    let mut buffer = vec![0_u8; 2048];
    let length = atomos_syscall::io::read(&source, &mut buffer)?;
    buffer.truncate(length);
    Ok(buffer)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use atomos_monotonic::{Moved, Now as _};

    use super::layout::{networks, plan};
    use super::{Internet, Prober, Wire, asked_round, carried, dhcp, port, read_handed};
    use crate::answer::Answer;
    use crate::settling::SETTLING;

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
            tunnelled: Vec::new(),
            watch: crate::taken::Watch::own_hardware(),
        }
    }

    /// Requirement: roadmap M18.55, a login's greeting is the prober's to
    /// ask, by its network, its account and the greeting the claim says.
    /// Technique: the claim as the wire writes it, of a prober standing
    /// nowhere. Oracle: not asked, saying the network it has no wire on.
    #[test]
    fn a_login_s_greeting_is_asked_by_the_prober_from_its_network() {
        let (claims, _) = crate::claim::read(
            "identity:greeting\t3\tidentity:-\tgreets\tlan\tnick\tMachine: gw\n",
        );
        assert_eq!(
            standing_nowhere().answered(&claims[0], false),
            Some(Answer::Failed("not asked: no wire is on lan".to_owned()))
        );
    }

    /// Verifies: attack-r7-1's disturbance -- the prober's DHCP servers
    /// are started again answering with the routes aimed at what the
    /// machine's tunnels carry, each waited for until it says it
    /// acknowledged a lease, and with none again; a resolver is left as it
    /// is. Technique: state transition (plain, routes, plain). Oracle: the
    /// server's arguments as `serve-dhcp` reads them.
    #[test]
    fn the_dhcp_servers_are_started_again_with_the_routes_and_waited_for() {
        use crate::dhcp::{Carrier, Routes};

        // A stand-in for the server: what it was started with said as an
        // acknowledgement, as the server says one.
        let server = |rest: &[&str]| -> Vec<String> {
            [
                "sh",
                "-c",
                "echo acknowledged \"$*\"; exec cat",
                "serve-dhcp",
            ]
            .iter()
            .chain(rest)
            .map(|word| (*word).to_owned())
            .collect()
        };
        let mut prober = standing_nowhere();
        prober.tunnelled = vec!["192.168.39.0/24".parse().expect("a prefix")];
        prober.served = vec![
            super::Served {
                service: super::Service::Dhcp,
                argv: server(&["wire", "198.18.0.1", "198.18.0.10", "24", "/dev/null"]),
                running: None,
            },
            super::Served {
                service: super::Service::Dns,
                argv: vec!["serve-dns".to_owned()],
                running: None,
            },
        ];
        let routes = Routes::aimed(Carrier::Classful, &prober.tunnelled);
        assert_eq!(prober.leasing(Some(&routes)), Ok(1));
        assert_eq!(
            prober.served[0].argv[3..],
            [
                "serve-dhcp",
                "wire",
                "198.18.0.1",
                "198.18.0.10",
                "24",
                "/dev/null",
                "classful",
                "192.168.39.0/24"
            ]
        );
        assert!(prober.served[0].running.is_some());
        assert!(prober.served[1].running.is_none(), "a resolver as it was");
        assert_eq!(prober.leasing(None), Ok(1));
        assert_eq!(prober.served[0].argv.len(), 9, "its routes gone again");
        // One started as no DHCP server is is said.
        prober.served[0].argv = vec!["cat".to_owned()];
        assert_eq!(
            prober.leasing(None),
            Err("a DHCP server started as no `serve-dhcp`".to_owned())
        );
    }

    /// Verifies: an acknowledgement is waited for as the server says it,
    /// and none said in time, or no output to say it on, is said.
    /// Technique: error guessing. Oracle: the server's line.
    #[test]
    fn a_renewal_is_waited_for_as_the_server_says_it() {
        // The server's output ends with the echo: no wait reaches its bound.
        let patience = atomos_testkit::timeout::Timeout::Answer.duration();
        let mut said = crate::answer::talk_to(&["echo", "acknowledged", "10.0.0.2"]).expect("echo");
        assert_eq!(super::renewed(&mut said, patience), Ok(()));
        assert_eq!(
            super::renewed(&mut said, patience),
            Err(
                "the DHCP server has no standard output to say it acknowledged a lease on"
                    .to_owned()
            )
        );
        let mut silent = crate::answer::talk_to(&["echo", "offered"]).expect("echo");
        assert_eq!(
            super::renewed(&mut silent, patience),
            Err("the machine renewed no lease from the DHCP server within 30 s".to_owned())
        );
    }

    #[test]
    fn a_claim_failing_in_the_probers_round_is_asked_again_for_the_window_after_its_pass() {
        // The provider's record fails on every ask, as no provider was
        // handed: the round asks it again for the whole window, counted from
        // the end of its pass -- the clock moves only by the round's pauses.
        let (claims, _) = crate::claim::read(
            "provider:kept/example.org\t4\tprovider:-\tkept\texample.org\n\
             system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n",
        );
        let clock = Moved::new();
        let started = clock.now();
        asked_round(
            &standing_nowhere(),
            &claims,
            &clock,
            false,
            &crate::transcript::Transcript::default(),
        );
        assert_eq!(clock.now() - started, SETTLING);
    }

    #[test]
    fn a_route_whose_ports_were_left_out_is_still_crossed_on_a_port_it_lets_through() {
        // Requirement: leaving a claim out of a run changes what is asked,
        // never how another claim is asked (Q-187). Technique: error
        // guessing from the gateway's breaking test of 2026-12-27, which
        // left out the route's ports and so crossed private->dmz on the
        // echo port the route drops. Oracle: the route's own ports, as its
        // forwards-port claims name them.
        let claims = "firewall:routes/private->dmz\t4\tfirewall.routes.from:53\troutes\t\
                      private\tdmz\n\
                      firewall:port/private->dmz/tcp/22\t4\tfirewall.routes.ports:54\t\
                      forwards-port\tprivate\tdmz\ttcp/22\n";
        let (every, asked) =
            super::stood_for_and_asked(claims, "firewall:port/private->dmz/tcp/22\n");
        assert_eq!(
            asked
                .iter()
                .map(|claim| claim.id.as_str())
                .collect::<Vec<_>>(),
            ["firewall:routes/private->dmz"]
        );
        assert_eq!(every.len(), 2);
        assert_eq!(
            super::standing::narrowed(&every)
                .into_iter()
                .collect::<Vec<_>>(),
            [(
                ("private".to_owned(), "dmz".to_owned()),
                "tcp/22".to_owned()
            )]
        );
        let (every, asked) = super::stood_for_and_asked(claims, "");
        assert_eq!((every.len(), asked.len()), (2, 2));
    }

    #[test]
    fn a_claim_failed_across_the_machine_is_said_after_the_prober_s_own_state() {
        // Technique: partition -- failed and asked from a network, held,
        // failed and asked from nowhere. Oracle: docs/boot/testd.md, "The
        // prober's state beside a failure": the state of each namespace the
        // prober stands in before the failed line, and nothing more else.
        let side = |name: &str, namespace: &str| super::Side {
            network: super::Network {
                name: name.to_owned(),
                provider: false,
                address: super::Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: namespace.to_owned(),
            stand: super::Stand::Client,
            named: None,
            another: None,
        };
        let prober = standing(vec![side("private", "probe1"), side("dmz", "probe2")]);
        let (claims, _) = crate::claim::read(
            "firewall:routes/private->dmz\t4\tfirewall.routes.from:53\troute-open\tprivate\tdmz\n\
             provider:kept/example.org\t4\tprovider:-\tkept\texample.org\n",
        );
        let took = crate::taken::Timed {
            took: std::time::Duration::from_millis(2030),
            hosted: crate::taken::Hosted::OwnHardware,
        };
        let failed = Answer::Failed("did not get through".to_owned());
        let addresses = |argv: &[&str]| match argv {
            ["ip", "-n", namespace, "-br", "addr", "show"] => Ok(format!("wire UP {namespace}\n")),
            _ => Ok(String::new()),
        };
        let at = 1_798_400_000_000;
        let said = super::probed_lines(&prober, &claims[0], (&failed, &took, at), addresses);
        assert_eq!(
            said,
            [
                "TESTD probed network probe1 addresses\twire UP probe1".to_owned(),
                "TESTD probed network probe2 addresses\twire UP probe2".to_owned(),
                failed.line(
                    atomos_test_world::answer::Speaker::Prober,
                    &claims[0],
                    (Some("private"), took.took, at),
                    &took.hosted,
                ),
            ]
        );
        assert!(
            said[2].starts_with(
                "TESTD probed failed firewall:routes/private->dmz [firewall.routes.from:53]\t\
                 did not get through\t"
            ) && said[2].contains("\tfrom=private\t")
                && said[2].contains("\ttook=2030"),
            "{}",
            said[2]
        );
        let unread = |_: &[&str]| -> Result<String, String> { panic!("nothing is read") };
        assert_eq!(
            super::probed_lines(
                &prober,
                &claims[0],
                (&Answer::Ok(crate::answer::value("")), &took, at),
                unread
            )
            .len(),
            1
        );
        assert_eq!(
            super::probed_lines(&prober, &claims[1], (&failed, &took, at), unread).len(),
            1
        );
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

    /// Requirement: decision 0405's differential, as the prober asks it: a
    /// page is asked by curl inside the namespace of the network the claim
    /// is asked from, at the machine's address there, and then by atomos's
    /// client, this daemon again, in the same namespace at the same address
    /// and port. Partitions: read alike, the claim is curl's; read apart,
    /// it fails. The oracle: the commands as `ip netns exec` takes them.
    #[test]
    fn a_page_is_asked_by_curl_and_by_atomos_s_client_from_the_claim_s_network() {
        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let sides = plan(&networks(ROUTER).expect("read"), &[wire], &[]).expect("planned");
        let mut prober = standing(sides);
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        let namespace = prober.side("private").expect("a side").namespace.clone();
        let page = "{\"state\":\"up\"}\napplication/json\n200";
        let asked = |own: &str| {
            let commands = std::cell::RefCell::new(Vec::new());
            let run = |argv: &[&str], _: std::time::Duration| {
                commands.borrow_mut().push(
                    argv.iter()
                        .map(|word| (*word).to_owned())
                        .collect::<Vec<_>>(),
                );
                let printed = if argv.contains(&"ask-page") {
                    own
                } else {
                    page
                };
                crate::answer::ran_once(
                    &["printf", "%s", printed],
                    atomos_testkit::timeout::Timeout::Start.duration(),
                )
            };
            let answer = prober.browsed(
                ("private", "private"),
                "http://router.example:8080/state",
                &super::pages::Requested {
                    method: "GET",
                    body: None,
                },
                ("200", "5", &super::pages::Held::Text("up")),
                true,
                &run,
            );
            (answer, commands.into_inner())
        };
        let (alike, commands) = asked(page);
        assert!(matches!(alike, Answer::Ok(_)), "{alike:?}");
        let program = super::itself().expect("this program");
        assert_eq!(commands.len(), 2);
        assert_eq!(
            commands[0][..5],
            ["ip", "netns", "exec", namespace.as_str(), "curl"]
        );
        assert_eq!(
            commands[1],
            [
                "ip",
                "netns",
                "exec",
                namespace.as_str(),
                program.as_str(),
                "ask-page",
                "192.168.10.1",
                "8080",
                "http://router.example:8080/state",
                "GET",
                "5"
            ]
        );
        let (apart, _) = asked("{\"state\":\"up\"}\napplication/json\n500");
        assert_eq!(
            apart,
            Answer::Failed(
                "GET http://router.example:8080/state at 192.168.10.1 from private is read \
                 apart by curl and atomos's client: curl read the status 200, atomos's \
                 client 500"
                    .to_owned()
            )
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
        let (claims, _) = crate::claim::read(
            "firewall:dhcp\t4\tfirewall:-\tport-open\tprivate\tudp/67\tprivate\n",
        );
        for (afresh, waited) in [(false, std::time::Duration::ZERO), (true, SETTLING)] {
            let clock = Moved::new();
            let started = clock.now();
            asked_round(
                &prober,
                &claims,
                &clock,
                afresh,
                &crate::transcript::Transcript::default(),
            );
            assert_eq!(clock.now() - started, waited, "afresh: {afresh}");
        }
    }

    #[test]
    fn a_probers_round_with_nothing_failing_is_not_drawn_out() {
        // A claim the prober does not ask, and an operator's own test, which
        // is asked on the line: nothing fails, nothing is waited for.
        let (claims, _) = crate::claim::read(
            "system:hostname\t2\tsystem:-\tfile-exists\t/etc/hostname\n\
             tests:reach\t4\ttests:1\tkept\texample.org\n",
        );
        let clock = Moved::new();
        let started = clock.now();
        asked_round(
            &standing_nowhere(),
            &claims,
            &clock,
            true,
            &crate::transcript::Transcript::default(),
        );
        assert_eq!(clock.now(), started);
    }

    /// The networks of a router that joins the world by DHCP and runs one
    /// network, as its test image carries them.
    pub(super) const ROUTER: &str = "uplink\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:30:01\tuntagged\t-\t-\n\
        private\tprovider\t192.168.10.1/24\t10\t-\t192.168.10.100-192.168.10.200\ttrunk\ttagged\t-\t-\n\
        dmz\tprovider\t172.16.0.1/28\t20\t-\t-\tpci-0000:00:12.0\tuntagged\t-\t-\n\
        office\tconsumer\t10.20.0.5/16\t-\t-\t-\t-\t-\t-\t-\n\
        isp\tconsumer\tpppoe\t7\t-\t-\t-\t-\t-\t-\n";

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_resolver_s_and_the_ip_layer_s_claims_are_the_prober_s_and_the_scan_the_scanner_s() {
        // The scan of every protocol is the scanner's, one network at a
        // time beside the scans of the ports; a signed name and the
        // unpredictable questions are asked one by one -- each read as the
        // prober's, asked from a network where no wire is, and so not
        // asked.
        use super::Asker::Scanner;
        let prober = standing(Vec::new());
        for (kind, fields, asker) in [
            ("protocols", &["lab", "1"][..], Some(Scanner)),
            ("authenticated", &["lab", "lab", "dane.example", "A"], None),
            (
                "unpredictable",
                &["lab", "lab", "unsigned.example", "200", "1025-65535"],
                None,
            ),
        ] {
            let claim = crate::claim::Claim {
                id: format!("{kind}/lab"),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(super::asker(&claim), asker, "{kind}");
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lab".to_owned())),
                "{kind}"
            );
        }
    }

    #[test]
    fn what_each_network_asks_is_asked_beside_the_others_and_said_in_order() {
        // Ports and echoes of the machine itself, asked as a client on a
        // wire asks them, each wire's one at a time, and the scans one
        // network at a time beside them; the names asked for, each beside
        // all the others; routes, whose limits are shared,
        // DHCP, whose client takes the wire's address, and everything else
        // after, one by one -- and every answer in its claim's place, as one
        // by one would have put it.
        use super::Asker::{Client, Scanner};
        let prober = standing(Vec::new());
        let claim = |kind: &str, fields: &[&str]| crate::claim::Claim {
            id: format!("{kind}/{}", fields.join("/")),
            live: true,
            origin: "-".to_owned(),
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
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
            (
                claim("routes", &["office", "lab", "desk", "10.0.0.9"]),
                None,
            ),
            (claim("routes", &["office", "lab", "tcp/80"]), None),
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
            (claim("reached-apart", &["office", "tcp/22"]), None),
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
        let asked: Vec<&crate::claim::Claim> = claims.iter().map(|(claim, _)| claim).collect();
        // Each asker's a lane; each name a lane of its own, two of one
        // network's too (stage 3 at c4329a0a: a network's names one after
        // another, fifteen seconds each); and the rest.
        assert_eq!(
            super::Lanes::of(&asked),
            super::Lanes {
                askers: vec![vec![4], vec![1, 3], vec![0], vec![9, 10]],
                names: vec![vec![18], vec![19], vec![20]],
                rest: vec![2, 5, 6, 7, 8, 11, 12, 13, 14, 15, 16, 17, 21],
            }
        );
        for afresh in [false, true] {
            let one_by_one: Vec<_> = asked
                .iter()
                .map(|claim| prober.answered(claim, afresh))
                .collect();
            let beside: Vec<_> = super::answered_beside_each_other(&prober, &asked, afresh)
                .into_iter()
                .map(|timed| timed.map(|(answer, _)| answer))
                .collect();
            assert_eq!(beside, one_by_one);
        }
    }

    #[test]
    fn a_name_kept_while_the_machine_reloads_is_asked_beside_the_other_names() {
        // Requirement: networks:lease_names_reloaded -- its client asks
        // from an address of its own, so its name is asked in a lane of its
        // own beside the other names, as they are. Technique: a round of a
        // name refused and a name kept. Oracle: docs/boot/testd.md, "Asked
        // on its line" (the names asked all beside each other).
        let claim = |kind: &str, fields: &[&str]| crate::claim::Claim {
            id: kind.to_owned(),
            live: true,
            origin: "-".to_owned(),
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        };
        let refused = claim(
            "name-refused",
            &["office", "wpad.example.org", "02:00:00:00:4e:04"],
        );
        let kept = claim(
            "names-reloaded",
            &["office", "atomos-reloaded.example.org", "02:00:00:00:4e:06"],
        );
        assert_eq!(
            super::Lanes::of(&[&refused, &kept]),
            super::Lanes {
                askers: Vec::new(),
                names: vec![vec![0], vec![1]],
                rest: Vec::new(),
            }
        );
    }

    /// A socket of the loopback's, as a test's stand-in for a raw one: what
    /// it sends goes to a port, and what it receives is the datagram alone,
    /// as a packet socket's is the packet.
    pub(super) fn datagrams() -> (std::net::UdpSocket, std::net::SocketAddrV4) {
        let socket =
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket of the loopback");
        let std::net::SocketAddr::V4(at) = socket.local_addr().expect("its address") else {
            panic!("an IPv4 address");
        };
        (socket, at)
    }

    /// An answer of `flags` and `window` from `from` to `to`, as the kernel
    /// hands it a packet socket.
    pub(super) fn answer(
        from: std::net::SocketAddrV4,
        to: std::net::SocketAddrV4,
        flags: u8,
        window: u16,
    ) -> Vec<u8> {
        let mut packet = atomos_testd::segment::syn(from, to, 7).to_vec();
        packet[33] = flags;
        packet[34..36].copy_from_slice(&window.to_be_bytes());
        packet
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
            tunnelled: Vec::new(),
            watch: crate::taken::Watch::own_hardware(),
        }
    }

    /// A prober that is a client on `lan`, in the namespace `probe0`, where
    /// the machine is at 192.0.2.1, handed `nick`'s key.
    pub(super) fn on_lan() -> Prober {
        let mut prober = standing(vec![super::Side {
            network: super::Network {
                name: "lan".to_owned(),
                provider: false,
                address: super::Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand: super::Stand::Client,
            named: None,
            another: None,
        }]);
        prober
            .targets
            .insert("lan".to_owned(), Ipv4Addr::new(192, 0, 2, 1));
        prober.logins.insert(
            "nick".to_owned(),
            std::path::PathBuf::from("/run/atomos-probe/logins/nick"),
        );
        prober
    }

    /// What a test's asker was asked to run and within what bound, and
    /// what its waiter waited for, in the order they were done.
    #[derive(Debug, PartialEq, Eq)]
    pub(super) enum Done {
        /// A command run, with the bound it was run within.
        Asked(Vec<String>, std::time::Duration),
        /// A pause waited out.
        Waited(std::time::Duration),
    }

    /// What a command run by the prober came to, as a stand-in of the
    /// command answers: whether it `worked`, what it printed and what it
    /// complained of -- run by `sh` for its exit status and its two streams.
    pub(super) fn ran(
        worked: bool,
        printed: &str,
        complained: &str,
    ) -> Result<crate::answer::Ran, String> {
        crate::answer::ran_once(
            &[
                "sh",
                "-c",
                "printf %s \"$1\"; printf %s \"$2\" >&2; exit \"$3\"",
                "sh",
                printed,
                complained,
                if worked { "0" } else { "1" },
            ],
            atomos_testkit::timeout::Timeout::Start.duration(),
        )
    }

    /// Requirement: Q-159 and roadmap M18.55, M4.182 -- the SSH claims and
    /// the operator's login are the prober's to ask, each from its network.
    /// Technique: each kind as the wire writes it, of a prober standing
    /// nowhere. Oracle: not asked, saying the network it has no wire on.
    #[test]
    fn the_ssh_claims_and_the_operator_s_login_are_asked_by_the_prober_from_their_network() {
        let (claims, _) = crate::claim::read(
            "ssh:audited/lan\t4\tssh.reachable_from:1\tssh-audited\tlan\tlan\n\
             ssh:identified/lan\t4\tssh.reachable_from:1\tssh-identified\tlan\tlan\n\
             tls:audited/lan\t4\tssh.reachable_from:1\taudited\tlan\tlan\tssh\n\
             ssh:logs_in\t4\tssh.users:1\tlogs-in\tlan\tnick\n",
        );
        assert_eq!(claims.len(), 4);
        for claim in &claims {
            assert_eq!(
                standing_nowhere().answered(claim, false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{}",
                claim.id
            );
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
            (
                "names-reloaded",
                &["lan", "atomos-reloaded.example.org", "02:00:00:00:4e:06"][..],
            ),
        ] {
            let claim = crate::claim::Claim {
                id: kind.to_owned(),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_clock_served_over_nts_is_asked_on_the_network_its_claim_names() {
        // time:nts_served/lan, as atomos-config writes it, asked on the
        // network named, where no wire is: not asked.
        let claim = crate::claim::Claim {
            id: "time:nts_served/lan".to_owned(),
            live: true,
            origin: "-".to_owned(),
            kind: "nts-time".to_owned(),
            fields: ["lan", "gw.home.arpa", "4460"].map(str::to_owned).to_vec(),
        };
        assert_eq!(
            standing(Vec::new()).answered(&claim, false),
            Some(Answer::Failed("not asked: no wire is on lan".to_owned()))
        );
    }

    #[test]
    fn a_lease_and_clients_kept_apart_are_asked_on_the_network_their_claims_name() {
        // Technique: equivalence partitioning of the DHCP claims that name
        // a network -- a lease within a range, none, and the clients kept
        // apart -- each asked on the network named, where no wire is.
        // Oracle: the claim catalogue as atomos-config writes it; not asked.
        let prober = standing(Vec::new());
        for (kind, fields) in [
            ("leased", &["lan", "192.168.10.100-192.168.10.200"][..]),
            ("not-leased", &["lan", "192.168.10.100-192.168.10.200"][..]),
            ("apart", &["lan"][..]),
        ] {
            let claim = crate::claim::Claim {
                id: kind.to_owned(),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{kind}"
            );
        }
    }

    #[test]
    fn a_flood_is_asked_in_the_manner_its_claim_writes_and_no_other() {
        // Asked on a network where no wire is, a flood in a manner it knows
        // is not asked for want of the wire; one in a manner it does not know
        // is not asked for want of the manner.
        let prober = standing(Vec::new());
        let flood = |manner: &str| crate::claim::Claim {
            id: "ingress:dhcp_flood/lan".to_owned(),
            live: true,
            origin: "-".to_owned(),
            kind: "dhcp-flood-withstood".to_owned(),
            fields: vec!["lan".to_owned(), manner.to_owned()],
        };
        for manner in ["made-up", "spoofed-source", "double-tagged"] {
            assert_eq!(
                prober.answered(&flood(manner), false),
                Some(Answer::Failed("not asked: no wire is on lan".to_owned())),
                "{manner}"
            );
        }
        assert_eq!(
            prober.answered(&flood("triple-tagged"), false),
            Some(Answer::Failed(
                "not asked: \"triple-tagged\" is no manner of flood".to_owned()
            ))
        );
    }

    #[test]
    fn a_reflection_is_asked_from_the_network_its_claim_names_as_the_announcer() {
        // Technique: equivalence partitioning of the reflector's two kinds
        // of claim, each asked between two networks where no wire is.
        // Oracle: the claim catalogue of decision 0284 -- the prober stands
        // as a device on the announcer first, and says it cannot there.
        let prober = standing(Vec::new());
        for (kind, fields) in [
            ("reflected", &["mdns", "dmz", "private", "tcp/80", "-"][..]),
            ("reflected-under-flood", &["dmz", "private", "tcp/80"][..]),
        ] {
            let claim = crate::claim::Claim {
                id: kind.to_owned(),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(
                prober.answered(&claim, false),
                Some(Answer::Failed("not asked: no wire is on dmz".to_owned())),
                "{kind}"
            );
        }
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
    fn a_port_is_its_protocol_and_its_number() {
        assert_eq!(port("tcp/443"), Some(("tcp", 443)));
        assert_eq!(port("udp/5060"), Some(("udp", 5060)));
        assert_eq!(port("sctp/9"), None);
        assert_eq!(port("tcp/https"), None);
        assert_eq!(port("tcp/70000"), None);
        assert_eq!(port("443"), None);
    }

    #[test]
    fn what_was_handed_is_read_and_the_dhcp_client_s_scripts_written_only_then() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let (from, run, packing) = (
            temporary.path().join("handed"),
            temporary.path().join("run"),
            temporary.path().join("packing"),
        );
        std::fs::create_dir(&packing).expect("a directory to pack in");
        // As QEMU shows what `atomos test` hands: the packed file, as the
        // entry's `raw`.
        let hand = |name: &str, contents: &str| {
            let packed =
                atomos_test_image::handed::written(&packing, name, contents).expect("packed");
            std::fs::create_dir_all(from.join(name)).expect("an entry");
            std::fs::copy(packed, from.join(name).join("raw")).expect("handed");
        };
        hand("claims", "the claims");
        hand("networks", "the networks");
        // Without its wires nothing was handed, and nothing is written.
        assert!(read_handed(&from, &run).expect("read").is_none());
        assert!(!run.exists(), "no scripts for a machine handed nothing");
        hand("wires", "the wires");
        hand("logins", "a login");
        hand("unasked", "");
        hand("zone", "the zone");
        let handed = read_handed(&from, &run).expect("read").expect("handed");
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
        assert_eq!(handed.written, Ok(()));
        assert!(run.join("bound").is_file() && run.join("handed.sh").is_file());
        // The zone unpacked where the resolvers serve it from.
        assert_eq!(
            std::fs::read_to_string(run.join(super::world::ZONE)).expect("the zone"),
            "the zone"
        );
        // And where it cannot be written, said by its path.
        std::fs::remove_file(run.join(super::world::ZONE)).expect("removed");
        std::fs::create_dir(run.join(super::world::ZONE)).expect("in the way");
        let handed = read_handed(&from, &run).expect("read").expect("handed");
        let Err(why) = handed.written else {
            panic!("a zone written over a directory");
        };
        assert!(
            why.starts_with(&format!("{}: ", run.join("zone").display())),
            "{why}"
        );
    }

    #[test]
    fn a_prober_asks_what_it_was_handed_and_fails_where_it_does_not_unpack() {
        // Decision table: handed nothing -- no prober, nothing failed --,
        // handed what it asks and what that asking came to, and handed what
        // does not unpack, which fails without asking anything.
        use super::probed;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-probed-")
            .tempdir()
            .expect("a directory of the test's own");
        let (from, run, packing) = (
            temporary.path().join("handed"),
            temporary.path().join("run"),
            temporary.path().join("packing"),
        );
        std::fs::create_dir(&packing).expect("a directory to pack in");
        for name in ["claims", "networks", "wires"] {
            let packed = atomos_test_image::handed::written(&packing, name, name).expect("packed");
            std::fs::create_dir_all(from.join(name)).expect("an entry");
            std::fs::copy(packed, from.join(name).join("raw")).expect("handed");
        }
        let asked = std::cell::Cell::new(0);
        let asking = |came: bool| {
            let asked = &asked;
            move |handed: &super::Handed| {
                assert_eq!(handed.claims, "claims");
                asked.set(asked.get() + 1);
                came
            }
        };
        let transcript = crate::transcript::Transcript::default();
        assert!(probed(Ok(None), asking(false), &transcript));
        for came in [true, false] {
            let handed = read_handed(&from, &run).expect("read").expect("handed");
            assert_eq!(probed(Ok(Some(handed)), asking(came), &transcript), came);
        }
        std::fs::write(from.join("claims").join("raw"), b"claims").expect("unpacked");
        assert!(!probed(read_handed(&from, &run), asking(true), &transcript));
        assert_eq!(
            asked.get(),
            2,
            "asked only where it was handed what it reads"
        );
    }

    #[test]
    fn a_file_handed_that_does_not_unpack_is_said_by_its_name_and_read_as_nothing() {
        // Requirement: a handed file cut short or not packed is no fewer
        // claims, it is the prober's failure, naming the file. Technique:
        // one fault each, in a required file and in one that may be left
        // out. Oracle: the error's words.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-unhanded-")
            .tempdir()
            .expect("a directory of the test's own");
        let (from, run, packing) = (
            temporary.path().join("handed"),
            temporary.path().join("run"),
            temporary.path().join("packing"),
        );
        std::fs::create_dir(&packing).expect("a directory to pack in");
        let raw = |name: &str, bytes: &[u8]| {
            std::fs::create_dir_all(from.join(name)).expect("an entry");
            std::fs::write(from.join(name).join("raw"), bytes).expect("handed");
        };
        let packed = |name: &str, contents: &str| {
            std::fs::read(
                atomos_test_image::handed::written(&packing, name, contents).expect("packed"),
            )
            .expect("read")
        };
        let claims = packed(
            "claims",
            &"a:b\t4\ta:-\tfile-equals\t/etc/x\ty\n".repeat(400),
        );
        raw("claims", &claims[..claims.len() - 4]);
        raw("networks", &packed("networks", "the networks"));
        raw("wires", &packed("wires", "the wires"));
        let why = read_handed(&from, &run)
            .map(|handed| handed.is_some())
            .expect_err("half the claims were read");
        assert!(
            why.to_string()
                .starts_with("claims was handed as no whole Zstandard frame"),
            "{why}"
        );
        raw("claims", &claims);
        raw("world", b"a world handed unpacked\n");
        let why = read_handed(&from, &run)
            .map(|handed| handed.is_some())
            .expect_err("a world not packed was read");
        assert!(
            why.to_string()
                .starts_with("world was handed as no whole Zstandard frame"),
            "{why}"
        );
        assert!(!run.exists(), "no scripts for what was not read");
    }

    /// The line format of docs/boot/testd.md (`http`'s media type and
    /// content, each `-` where none) as the oracle, by equivalence
    /// partition: none carried is none; bytes in base64 are written whole
    /// to the file curl reads; a media type with no bytes, bytes with no
    /// media type, and what is no base64 are each refused, saying why.
    #[test]
    fn a_request_s_content_is_written_whole_or_refused_as_the_line_says() {
        use super::Carried;

        let temporary = tempfile::tempdir().expect("a directory");
        let file = temporary.path().join("body");
        assert_eq!(carried(("-", "-", "-"), &file), Ok(Carried::Nothing));
        let encoded = atomos_cryptography::base64::encode(b"{\"offset\": 0.25}\n\xff");
        assert_eq!(
            carried(("application/json", "a.json", &encoded), &file),
            Ok(Carried::Body("application/json", file.as_path()))
        );
        assert_eq!(
            std::fs::read(&file).expect("written"),
            b"{\"offset\": 0.25}\n\xff"
        );
        assert_eq!(
            carried(("application/json", "a.json", "-"), &file),
            Ok(Carried::Uncarried)
        );
        for contradicting in [
            ("-", "a.json", "-"),
            ("-", "-", encoded.as_str()),
            ("text/plain", "-", encoded.as_str()),
            ("text/plain", "-", "-"),
        ] {
            assert!(
                carried(contradicting, &file).is_err_and(|why| why.contains("no media type")),
                "{contradicting:?}"
            );
        }
        assert!(
            carried(("text/plain", "a.txt", "*"), &file)
                .is_err_and(|why| why.contains("no base64"))
        );
        let nowhere = temporary.path().join("missing").join("body");
        assert!(
            carried(("text/plain", "a.txt", &encoded), &nowhere)
                .is_err_and(|why| why.starts_with("writing "))
        );
    }

    /// Requirement M3.150 and Q-230, by equivalence partition of a claim
    /// asked again on the prober's line, the oracle docs/boot/testd.md's
    /// "Asked on its line": `ask <id>` asks it as the first round did, and
    /// `beyond <id>` asks a certificate's horizon past it -- each said as a
    /// line of its own, with the claim's declaration; a claim with no
    /// horizon is not asked beyond it, and one the prober was not handed is
    /// said so.
    #[test]
    fn a_claim_asked_again_on_the_line_is_said_by_its_id_now_or_beyond_its_horizon() {
        use super::tls::When;

        let prober = standing_nowhere();
        let claim = |id: &str, kind: &str, fields: &[&str]| crate::claim::Claim {
            id: id.to_owned(),
            live: true,
            origin: "tests.tls:9".to_owned(),
            kind: kind.to_owned(),
            fields: fields.iter().map(|field| (*field).to_owned()).collect(),
        };
        let claims = [
            claim(
                "tests:a-day",
                "tls",
                &["lan", "lan", "x.example.org", "443", "86400"],
            ),
            claim(
                "tests:trusted",
                "tls",
                &["lan", "lan", "x.example.org", "443"],
            ),
            claim(
                "system:hostname/live",
                "file-contains",
                &["/etc/hostname", "gw"],
            ),
        ];
        // How long asking took and when its verdict was given are
        // measured, and so left out of the line compared: the oracle is the
        // line format of docs/boot/testd.md, the claim's kind and what was
        // asked among it.
        let said = |id: &str, when| {
            let line = super::said_again(&prober, &claims, id, when);
            let mut answer = atomos_test_world::answer::Answer::read(&line).expect("an answer");
            assert!(answer.at.is_some(), "{line}");
            answer.took = None;
            answer.at = None;
            answer.written()
        };
        for when in [When::Now, When::Beyond] {
            assert_eq!(
                said("tests:a-day", when),
                "TESTD probed failed tests:a-day [tests.tls:9]\tnot asked: no wire is on lan\t\
                 kind=tls\tasked=lan\\tlan\\tx.example.org\\t443\\t86400"
            );
        }
        assert_eq!(
            said("tests:trusted", When::Beyond),
            "TESTD probed failed tests:trusted [tests.tls:9]\tnot asked: no horizon of a \
             certificate to ask beyond\tkind=tls\tasked=lan\\tlan\\tx.example.org\\t443"
        );
        for (id, when) in [
            ("system:hostname/live", When::Now),
            ("tests:none", When::Now),
            ("tests:none", When::Beyond),
        ] {
            assert_eq!(
                said(id, when),
                format!("TESTD probed failed {id} [-]\tnot asked: no claim of the prober's")
            );
        }
    }

    /// The `http`, `http-node` and `tls` lines a prober on no wire is
    /// handed: each read as its kind's fields say, and refused -- never
    /// asked as another -- where they do not, the oracle the line format.
    #[test]
    fn the_new_lines_of_a_page_and_a_certificate_are_read_by_their_fields() {
        let prober = standing_nowhere();
        let tested = |kind: &str, fields: &[&str]| prober.tested(kind, fields, false);
        let page = ["lan", "lan", "http://x/", "200", "10", "GET", "-", "-", "-"];
        // Asked, and not asked for want of a wire: read.
        for (kind, held) in [
            ("http", &[][..]),
            ("http", &["ok"][..]),
            ("http-node", &["$.a"][..]),
            ("http-node-not", &["$.a", "1"][..]),
        ] {
            let fields: Vec<&str> = page.iter().chain(held).copied().collect();
            assert!(
                matches!(tested(kind, &fields), Some(Answer::Failed(why)) if why.starts_with("not asked: ")),
                "{kind} {fields:?}"
            );
        }
        let refused = |kind: &str, held: &[&str]| {
            let fields: Vec<&str> = page.iter().chain(held).copied().collect();
            tested(kind, &fields)
        };
        assert_eq!(refused("http", &["a", "b"]), None, "two texts");
        assert_eq!(refused("http-node", &[]), None, "no query");
        assert_eq!(refused("http-node", &["$", "1", "2"]), None, "two values");
        assert!(matches!(
            refused("http-node", &["a"]),
            Some(Answer::Failed(why)) if why.contains("is no JSONPath query")
        ));
        // A content the claims were handed without is not asked at all;
        // one whose fields contradict each other cannot be.
        let mut uncarried = page.to_vec();
        uncarried[6] = "text/plain";
        uncarried[7] = "a.txt";
        assert_eq!(tested("http", &uncarried), None);
        let mut contradicting = page.to_vec();
        contradicting[6] = "text/plain";
        assert!(matches!(
            tested("http", &contradicting),
            Some(Answer::Failed(why)) if why.contains("no media type")
        ));
        for fields in [
            &["lan", "lan", "x.example", "443"][..],
            &["lan", "lan", "x.example", "443", "86400"][..],
        ] {
            assert!(
                matches!(tested("tls", fields), Some(Answer::Failed(_))),
                "{fields:?}"
            );
        }
        assert_eq!(tested("tls", &["lan", "lan", "x", "443", "1", "2"]), None);
    }

    #[test]
    fn a_silent_descriptor_is_heard_as_timed_out_and_one_that_answers_as_what_it_sent() {
        // Requirement: a probe's wait for one message ends at its bound and
        // says so, or with the message (roadmap M21.7). Technique:
        // partition -- a socket that stays silent, asked with no wait, one
        // that answers. Oracle: the bytes written, and TIMEDOUT.
        use std::io::Write as _;
        use std::time::Duration;

        let (silent, _kept) = std::os::unix::net::UnixStream::pair().expect("a pair");
        assert_eq!(
            super::heard_within(&silent, Duration::ZERO),
            Err(atomos_syscall_process::Errno::TIMEDOUT)
        );
        let (heard, mut sending) = std::os::unix::net::UnixStream::pair().expect("a pair");
        sending.write_all(b"frame").expect("written");
        assert_eq!(
            super::heard_within(&heard, atomos_testkit::timeout::Timeout::Answer.duration()),
            Ok(b"frame".to_vec())
        );
    }
}
