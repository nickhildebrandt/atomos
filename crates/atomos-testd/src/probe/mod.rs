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
//! under test, its networks ([`atomos_test_world::claim`]'s format, and the one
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
mod connecting;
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
pub(crate) mod proven;
mod provider;
pub(crate) mod reflect;
mod speaking;
mod ssh;
mod standing;
pub(crate) mod starvation;
pub(crate) mod timing;
pub(crate) mod tls;
mod tunnels;
mod unleased;
mod world;

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_port::Port;
use atomos_test_world::claim::{Body, Check, Claim, Holding, PageFrom};

use self::crossing::answering;
use self::forged::source_port;
use self::layout::{at_the_gateways, network_of, networks, plan, provided, wires};
use self::lookup::resolved;
use self::provider::kept;
use self::tunnels::devices;
use self::world::world;
use crate::answer::{Answer, Running, output_within, start, talk_to};
use crate::asked::Service;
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
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Port(port) => formatter.write_str(&port.written()),
            Self::Echo => formatter.write_str("icmp"),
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
/// (Q-187): what it serves, the command that starts it, it while it runs,
/// and -- a DHCP server of a network that is no way out -- what the routes
/// it says are drawn from.
#[derive(Debug)]
struct Served {
    service: Service,
    argv: Vec<String>,
    running: Option<Running>,
    aside: Option<crate::dhcp::Aside>,
    /// What a DHCP server started again said since, line by line
    /// ([`heard`]); none for one started as it first was. Held under a
    /// lock, as the prober is asked from threads of its own.
    heard: Option<std::sync::Mutex<std::sync::mpsc::Receiver<String>>>,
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

/// How long the machine is given to lose a lease it can no longer renew
/// and ask for one anew ([`Prober::lost`]): its lease, twenty seconds on a
/// network that is no way out, run out from its last renewal, and as long
/// again for its client to start over -- the bound of [`RENEWED`].
const LOST: Duration = RENEWED;

/// What `running`, a DHCP server, says on its standard output, line by
/// line: read by a thread of its own, which reads on to its end so that
/// the server is never held up by a full pipe.
///
/// # Errors
///
/// Where it has no standard output to say anything on.
fn heard(running: &mut Running) -> Result<std::sync::mpsc::Receiver<String>, String> {
    use std::io::BufRead as _;

    let output = running
        .output()
        .ok_or("the DHCP server has no standard output to say what it answered on")?;
    let (told, heard) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(output)
            .lines()
            .map_while(Result::ok)
        {
            let _ = told.send(line);
        }
    });
    Ok(heard)
}

/// Until a line `heard` of a DHCP server starts with `word`, `patience` at
/// most; what it said before now is passed over.
fn said_within(
    heard: &std::sync::mpsc::Receiver<String>,
    word: &str,
    patience: Duration,
) -> Result<(), ()> {
    let until = std::time::Instant::now() + patience;
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        match heard.recv_timeout(left) {
            Ok(line) if line.starts_with(word) => return Ok(()),
            Ok(_) => {}
            Err(_) => return Err(()),
        }
    }
}

/// Until the DHCP server `heard` says it acknowledged a lease
/// (`crate::dhcp::ACKNOWLEDGED`), `patience` at most.
///
/// # Errors
///
/// Where it says none in time.
fn renewed(heard: &std::sync::mpsc::Receiver<String>, patience: Duration) -> Result<(), String> {
    said_within(heard, crate::dhcp::ACKNOWLEDGED, patience).map_err(|()| {
        format!(
            "the machine renewed no lease from the DHCP server within {} s",
            patience.as_secs()
        )
    })
}

/// Until the DHCP server `heard` says it offered a lease
/// (`crate::dhcp::OFFERED`) -- an answer to a discovery, which a client
/// sends only once it holds no lease: the one it held lost --, `patience`
/// at most.
///
/// # Errors
///
/// Where it says none in time: the machine kept its lease.
fn offered_again(
    heard: &std::sync::mpsc::Receiver<String>,
    patience: Duration,
) -> Result<(), String> {
    said_within(heard, crate::dhcp::OFFERED, patience).map_err(|()| {
        format!(
            "the machine asked the DHCP server for no lease anew within {} s: it kept the one \
             it held",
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

/// This daemon, as the program a namespace runs to serve DHCP or to listen:
/// its path exactly as the kernel gives it.
pub(crate) fn itself() -> Result<PathBuf, String> {
    this_program(std::env::current_exe())
}

/// The path of this daemon as the kernel `found` it, or why it is not
/// known.
fn this_program(found: Result<PathBuf, std::io::Error>) -> Result<PathBuf, String> {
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
    /// Start a server of the world's, kept as one a disturbance takes away
    /// -- a DHCP server started in the namespace of a network that is no
    /// way out (`ip netns exec <namespace>`, [`Self::aside_in`]) answering
    /// as a hostile one there would from the first, for a lease of
    /// [`crate::dhcp::ASIDE_LEASE`] (finding acts-r5-1).
    fn serving(&mut self, service: Service, argv: &[&str]) -> Result<(), String> {
        self.serving_by(service, argv, &start)
    }

    /// [`Self::serving`], the server started by `starter`.
    fn serving_by(
        &mut self,
        service: Service,
        argv: &[&str],
        starter: dhcp::Starter<'_>,
    ) -> Result<(), String> {
        let aside = argv
            .get(3)
            .filter(|_| service == Service::Dhcp)
            .and_then(|namespace| self.aside_in(namespace));
        let argv = crate::dhcp::started_aside(argv, aside);
        let running = Some(starter(
            &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        )?);
        self.served.push(Served {
            service,
            argv,
            running,
            aside,
            heard: None,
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
                served.heard = None;
            } else if served.running.is_none() {
                let argv: Vec<&str> = served.argv.iter().map(String::as_str).collect();
                served.running = Some(start(&argv)?);
            }
        }
        Ok(count)
    }

    /// Every DHCP server started again answering as `leasing` says -- on a
    /// way out, routes aimed at what the machine's tunnels carry, where
    /// they carry anything, or none; on a network that is no way out, its
    /// hostile set by a carrier or its site alone ([`crate::dhcp::Aside`])
    /// -- and waited for until the machine renewed its lease from it,
    /// [`RENEWED`] at most; one whose answer does not change left as it
    /// is: how many there are. What the machine's tunnels carry, a hostile
    /// server on the way out aims at (attack-r7-1, `TunnelVision`); what
    /// would make a network that is no way out the way out, a hostile
    /// server there (finding acts-r5-1).
    fn leasing(&mut self, leasing: crate::dhcp::Leasing) -> Result<usize, String> {
        let tunnelled = self.tunnelled.clone();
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
            // prefix and the file it writes the address to; then how long
            // a lease lasts, where it says; then its routes.
            let mut argv: Vec<String> = served.argv.iter().take(at + 6).cloned().collect();
            let routes = match (served.aside, leasing) {
                (Some(aside), leasing) => {
                    argv.push(crate::dhcp::ASIDE_LEASE.to_string());
                    Some(aside.routes(leasing))
                }
                (None, crate::dhcp::Leasing::By(carrier)) if !tunnelled.is_empty() => {
                    Some(crate::dhcp::Routes::aimed(carrier, &tunnelled))
                }
                (None, _) => None,
            };
            argv.extend(routes.iter().flat_map(crate::dhcp::Routes::written));
            if argv == served.argv && served.running.is_some() {
                continue;
            }
            served.argv = argv;
            // The one before gone first: its port is the next one's.
            served.running = None;
            served.heard = None;
            let argv: Vec<&str> = served.argv.iter().map(String::as_str).collect();
            let mut running = talk_to(&argv)?;
            let said = heard(&mut running)?;
            renewed(&said, RENEWED)?;
            served.running = Some(running);
            served.heard = Some(std::sync::Mutex::new(said));
        }
        Ok(count)
    }

    /// Until the machine, its lease on `network` lost, asks the DHCP server
    /// there for one anew ([`offered_again`]), [`LOST`] at most: a renewal
    /// it no longer hears the answer of -- the server's acknowledgement by
    /// unicast routed away -- lost (the study leasewayout's G1).
    ///
    /// # Errors
    ///
    /// The prober stands on no such network, serves DHCP there as it first
    /// did -- unheard --, or the machine kept its lease.
    fn lost(&self, network: &str) -> Result<(), String> {
        let namespace = self
            .sides
            .iter()
            .find(|side| side.network.name == network)
            .map(|side| side.namespace.clone())
            .ok_or_else(|| format!("the prober stands on no network {network}"))?;
        let heard = self
            .served
            .iter()
            .find(|served| {
                served.service == Service::Dhcp && served.argv.get(3) == Some(&namespace)
            })
            .ok_or_else(|| format!("the prober serves no DHCP on {network}"))?
            .heard
            .as_ref()
            .ok_or_else(|| {
                format!("the DHCP server on {network} is the first, whose answers go unheard")
            })?;
        let heard = heard
            .lock()
            .map_err(|_| format!("what the DHCP server on {network} said was not kept whole"))?;
        // What it said before now is not the machine asking anew.
        while heard.try_recv().is_ok() {}
        offered_again(&heard, LOST)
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
    /// prober learnt of DHCP on the network the claim is asked from
    /// ([`asked_on`]) is forgotten first ([`Prober::unsettled_on`]), and the
    /// claim asked as [`Prober::answered`] asks it. What other networks
    /// answered stands: each claim asked again of them forgets theirs in
    /// turn.
    fn answered_again(&self, claim: &Claim, afresh: bool) -> Option<(Answer, Timed)> {
        if let Some(network) = asked_on(&claim.check) {
            self.unsettled_on(network);
        }
        self.answered_timed(claim, afresh)
    }

    /// [`Prober::answered`], how long asking it took and what the prober's
    /// host took meanwhile ([`crate::taken`]).
    fn answered_timed(&self, claim: &Claim, afresh: bool) -> Option<(Answer, Timed)> {
        let (answer, timed) = self.watch.timed(|| self.answered(claim, afresh));
        Some((answer?, timed))
    }

    /// The network `claim` is asked from ([`asked_on`]), where the prober
    /// stands on a network of that name.
    fn asked_from<'c>(&self, claim: &'c Claim) -> Option<&'c str> {
        asked_on(&claim.check).filter(|network| self.side(network).is_some())
    }

    /// A `tls` claim's horizon asked one second past the last instant its
    /// certificate lasts ([`tls::When::Beyond`]), where it must fail -- or,
    /// for a claim with no horizon, why it is not asked so.
    fn asked_beyond(&self, claim: &Claim) -> Answer {
        match &claim.check {
            Check::Certified(asked) if asked.answered => match asked.valid_for {
                Some(seconds) => self.certified(
                    (&asked.network, &asked.on),
                    (&asked.name, asked.port),
                    Some((seconds, tls::When::Beyond)),
                    true,
                ),
                None => Answer::Unasked(
                    "not asked: no horizon of a certificate to ask beyond".to_owned(),
                ),
            },
            _ => Answer::Unasked("not asked: no horizon of a certificate to ask beyond".to_owned()),
        }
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
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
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
                    .copied()
                    .unwrap_or(CROSSING);
                self.crossing(from, to, Asked::Port(crossed), true)
            }
            // Nothing crosses at all -- tried on the echo port, which no
            // route open to some ports carries -- or not on this port.
            Check::DoesNotRouteFrom { from, to, port } => {
                self.crossing(from, to, Asked::Port(port.unwrap_or(CROSSING)), false)
            }
            Check::ForwardsPort { from, to, port } => {
                self.crossing(from, to, Asked::Port(*port), true)
            }
            // An echo, which crosses by a rule of its own.
            Check::Echoed { from, to, answered } => self.crossing(from, to, Asked::Echo, *answered),
            // The SSH server, audited or asked how it identifies itself, each
            // by this daemon again, from the auditor's own address -- or from
            // the prober's, a pause after it for the connection it took
            // (`ssh_asked`).
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: where the auditor asks from the prober's own address, that client's share of the SSH server's connection limit let refill, of which the server's limiter says nothing"
            )]
            Check::SshAudited { network, on } => self.ssh_asked(
                "ssh-audited",
                (network, on),
                (&run, &output_within, &std::thread::sleep),
            ),
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: where the auditor asks from the prober's own address, that client's share of the SSH server's connection limit let refill, of which the server's limiter says nothing"
            )]
            Check::SshIdentified { network, on } => self.ssh_asked(
                "ssh-identified",
                (network, on),
                (&run, &output_within, &std::thread::sleep),
            ),
            Check::JoinedAs { network, peer, out } => self.as_device(network, peer, *out),
            Check::LogsIn { network, account } => {
                self.as_the_operator(network, account, &output_within)
            }
            Check::Greets {
                network,
                account,
                greeting,
            } => self.as_a_person((network, account), greeting, &crate::answer::talk_to),
            Check::Kept { domain } => match &self.provided {
                Ok((directory, target)) => kept(directory, domain, *target),
                Err(why) => unasked(why.clone()),
            },
            Check::TlsAudited(server) => self.as_an_auditor(
                (&server.network, &server.on),
                &server.name,
                server.port,
                (server.speaks, server.excepted),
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
            // What anybody may send in the prober's own name, past a
            // sender's ceiling, while its honest client connects -- or the
            // device it stands as makes its handshake anew.
            Check::Proven { network, port } => {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "test subject: the lead of a device's handshake into what is \
                              sent in its name, handed in so that its tests run without one"
                )]
                let pause = &std::thread::sleep;
                self.proven(network, *port, (&run, (&tunnels::handshaken, &pause)))
            }
            // A client kept apart reaching the machine, as Windows and macOS
            // take a neighbour's answer (Q-492).
            Check::ReachedApart { network, port } => self.reached_apart(network, *port, &run),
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
            Check::Page(asked) => return self.page_asked(asked),
            Check::Certified(asked) => self.certified(
                (&asked.network, &asked.on),
                (&asked.name, asked.port),
                asked.valid_for.map(|seconds| (seconds, tls::When::Now)),
                asked.answered,
            ),
            Check::NtsServed {
                network,
                name,
                port,
            } => self.served_over_nts((network, name, *port), &|| self.roots(), &run),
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
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the \
                          flood let run its first second, which the machine does not say to the \
                          prober"
            )]
            Check::DhcpFloodWithstood { network, flood } => self.flood_withstood(
                (network, *flood),
                (&run, &std::thread::sleep),
                atomos_syscall_process::random::Source,
            ),
            Check::DhcpAlone { from, served } => self.heard_alone((from, served), &run),
            check @ (Check::NameRefused { .. } | Check::NamesReloaded { .. }) => {
                return self.name_asked(check, dhcp::SYSTEM);
            }
            Check::Exposed {
                network,
                on,
                ports,
                answered,
            } => self.scanned((network, on), ports, (*answered, afresh), &output_within),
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
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: where the auditor asks from the prober's own address, that client's share of the SSH server's connection limit let refill after an SSH audit, of which the server's limiter says nothing"
            )]
            Check::Audited {
                network,
                on,
                target,
                answered,
            } => self.audited_by(
                (network, on),
                (target, *answered),
                (&run, &output_within, &std::thread::sleep),
            ),
            // What the machine's reflector passes between two networks, its
            // devices labelled anew each time it is asked.
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the listener let join its group before the first announcement, and a device let announce itself into the flood, neither of which the machine says to the prober"
            )]
            Check::Reflected {
                protocol,
                announcer,
                listener,
                seen,
                unseen,
            } => self.reflected(
                (*protocol, announcer, listener),
                (seen.as_ref(), unseen.as_ref()),
                (&run, &std::thread::sleep),
                &reflect::asking(SystemTime::now()),
            ),
            #[expect(
                clippy::disallowed_methods,
                reason = "the probe's pause, handed in so that its tests run without one: the listener let join its group before the first announcement, and a device let announce itself into the flood, neither of which the machine says to the prober"
            )]
            Check::ReflectedUnderFlood {
                announcer,
                listener,
                announced,
            } => self.reflected_under_flood(
                (announcer, listener),
                announced,
                (&run, &std::thread::sleep),
                &reflect::asking(SystemTime::now()),
            ),
            Check::FileEquals { .. }
            | Check::MemoryAvailable { .. }
            | Check::SpaceAvailable { .. }
            | Check::ArcLimits { .. }
            | Check::MemoryShare { .. }
            | Check::UnitCapabilities { .. }
            | Check::FullyNamed { .. }
            | Check::SshdReads { .. }
            | Check::TimeSourceAnswers { .. }
            | Check::KeaServesNot { .. }
            | Check::LinkHeld { .. }
            | Check::Routed { .. }
            | Check::SentRefused { .. }
            | Check::FileContains { .. }
            | Check::PathIs { .. }
            | Check::SymlinkTargetEndsWith { .. }
            | Check::CommandOutputContains { .. }
            | Check::CommandOutputExcludes { .. }
            | Check::CommandSucceeds { .. }
            | Check::Attack { .. }
            | Check::CommandRefused { .. }
            | Check::FileMode { .. }
            | Check::FileAcl { .. }
            | Check::FileModeFromSource { .. }
            | Check::FileOwner { .. }
            | Check::FileGroup { .. }
            | Check::PasswordLocked { .. }
            | Check::TreeMatchesSource { .. }
            | Check::FileMatchesSource { .. }
            | Check::ClockAnswers { .. }
            | Check::IngressVerdicts
            | Check::IngressAttached { .. }
            | Check::IngressJudged { .. }
            | Check::IngressUncarried { .. }
            | Check::IngressServed { .. }
            | Check::DhcpRestarted { .. }
            | Check::IngressLatePort { .. }
            | Check::IngressVlanRemade { .. }
            | Check::IngressPrivilegeUnheld
            | Check::HardwareSeen { .. }
            | Check::MemoryPeak { .. }
            | Check::Logged(_)
            | Check::ArtefactExists { .. }
            | Check::TimeZoneIs { .. }
            | Check::ConsoleKeymapIs { .. }
            | Check::MachineIdKept
            | Check::UdfMountedReadOnly { .. }
            | Check::WiresEncrypted(_)
            | Check::NoPrivateKeyMaterial { .. }
            | Check::Unbuilt { .. }
            | Check::NoLogFiles { .. }
            | Check::DefaultApplication { .. }
            | Check::ManualPage { .. }
            | Check::MountOption { .. }
            | Check::NothingRefused
            | Check::KernelSetting { .. }
            | Check::AnswersAnew { .. }
            | Check::RunWatched { .. }
            | Check::Provoking { .. }
            | Check::MountsHeld { .. }
            | Check::NothingRaised { .. }
            | Check::LeaseAside(_)
            | Check::ResolvedHere(_)
            | Check::PodsTasks { .. }
            | Check::OnceStarted { .. }
            | Check::DevicesTranslated
            | Check::ProfileEnforced { .. }
            | Check::PoolServiceRuns { .. }
            | Check::Steps(_)
            | Check::Act(_)
            | Check::NeighbourTold { .. }
            | Check::WireguardListens { .. }
            | Check::WireguardKeyed { .. }
            | Check::WireguardPeer { .. }
            | Check::IsolationLeakSaid { .. }
            | Check::SocketsAttributed { .. }
            | Check::ListenersDeclared { .. }
            | Check::UnitActive { .. }
            | Check::UnitInactive { .. }
            | Check::UnitSteady { .. }
            | Check::UnitListens { .. }
            | Check::WritesDeclared { .. }
            | Check::Translated { .. }
            | Check::FontScripts { .. } => return None,
        })
    }

    /// A page's claim (`http`, `http-node`): asked with its method and its
    /// content, and held to its status and its text or its node -- or
    /// `None` where its request carries content the claims were handed
    /// without.
    fn page_asked(&self, asked: &PageFrom) -> Option<Answer> {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let held = match &asked.holds {
            Holding::Status => pages::Held::Status,
            Holding::Text(text) => pages::Held::Text(text),
            Holding::Node { path, value } => match atomos_jsonpath::Query::read(path) {
                Ok(query) => pages::Held::Node {
                    query,
                    value: value.as_deref(),
                },
                Err(refusal) => {
                    return Some(unasked(format!(
                        "{path:?} is no JSONPath query: {}",
                        atomos_error::said(&refusal)
                    )));
                }
            },
        };
        let file = pages::body_file();
        let body = match carried(asked.body.as_ref(), &file) {
            // A request whose content the claims were handed without --
            // tested from an image rather than from its configuration --
            // is not asked: it is said among what nobody asked.
            Ok(Carried::Uncarried) => return None,
            Ok(Carried::Nothing) => None,
            Ok(Carried::Body(media_type, file)) => Some((media_type, file)),
            Err(why) => return Some(unasked(why)),
        };
        let requested = pages::Requested {
            method: &asked.method,
            body,
        };
        Some(self.browsed(
            (&asked.network, &asked.on),
            &asked.url,
            &requested,
            (asked.status, asked.seconds, &held),
            asked.answered,
            &output_within,
        ))
    }
}

/// The network a claim the prober asks is asked from -- its first field, as
/// every claim of the prober's writes it -- where it is asked from one:
/// whose DHCP the prober forgets before it asks it again, and which its
/// answer's line names. A `kept` claim names a domain, and a `reflected`
/// one its protocol, first: neither is asked from a network so named.
#[expect(
    clippy::too_many_lines,
    clippy::match_same_arms,
    reason = "one arm per kind, exhaustive, so that a kind added and not placed here is a \
              compile error; the kinds asked from no network stand apart by why"
)]
fn asked_on(check: &Check) -> Option<&str> {
    Some(match check {
        Check::PortReachableFrom { network, .. }
        | Check::PortNotReachableFrom { network, .. }
        | Check::EchoAnswered { network, .. }
        | Check::SshAudited { network, .. }
        | Check::SshIdentified { network, .. }
        | Check::JoinedAs { network, .. }
        | Check::LogsIn { network, .. }
        | Check::Greets { network, .. }
        | Check::AnswersFor { network, .. }
        | Check::Synproxied { network, .. }
        | Check::WindowScaled { network, .. }
        | Check::Unspoofed { network, .. }
        | Check::BogonRefused { network, .. }
        | Check::AnsweredAfar { network, .. }
        | Check::Proven { network, .. }
        | Check::ReachedApart { network, .. }
        | Check::NtsServed { network, .. }
        | Check::Clocked { network, .. }
        | Check::Leased { network, .. }
        | Check::Apart { network }
        | Check::DhcpFloodWithstood { network, .. }
        | Check::NameRefused { network, .. }
        | Check::NamesReloaded { network, .. }
        | Check::Exposed { network, .. }
        | Check::Encrypted { network, .. }
        | Check::Latency { network, .. }
        | Check::Audited { network, .. } => network,
        Check::RoutesFrom { from, .. }
        | Check::DoesNotRouteFrom { from, .. }
        | Check::ForwardsPort { from, .. }
        | Check::Echoed { from, .. }
        | Check::DhcpAlone { from, .. } => from,
        Check::ReflectedUnderFlood { announcer, .. } => announcer,
        Check::TlsAudited(server) => &server.network,
        Check::Resolves(asked) => &asked.network,
        Check::Page(asked) => &asked.network,
        Check::Certified(asked) => &asked.network,
        // The prober's own, first naming a domain or a protocol.
        Check::Kept { .. } | Check::Reflected { .. } => return None,
        // Another claim inside, which the machine asks, not the prober.
        Check::Unbuilt { .. } | Check::Provoking { .. } | Check::OnceStarted { .. } => return None,
        // Asked of the machine itself.
        Check::FileEquals { .. }
        | Check::MemoryAvailable { .. }
        | Check::SpaceAvailable { .. }
        | Check::ArcLimits { .. }
        | Check::MemoryShare { .. }
        | Check::UnitCapabilities { .. }
        | Check::FullyNamed { .. }
        | Check::SshdReads { .. }
        | Check::TimeSourceAnswers { .. }
        | Check::KeaServesNot { .. }
        | Check::LinkHeld { .. }
        | Check::Routed { .. }
        | Check::SentRefused { .. }
        | Check::FileContains { .. }
        | Check::PathIs { .. }
        | Check::SymlinkTargetEndsWith { .. }
        | Check::CommandOutputContains { .. }
        | Check::CommandOutputExcludes { .. }
        | Check::CommandSucceeds { .. }
        | Check::Attack { .. }
        | Check::CommandRefused { .. }
        | Check::FileMode { .. }
        | Check::FileAcl { .. }
        | Check::FileModeFromSource { .. }
        | Check::FileOwner { .. }
        | Check::FileGroup { .. }
        | Check::PasswordLocked { .. }
        | Check::TreeMatchesSource { .. }
        | Check::FileMatchesSource { .. }
        | Check::ClockAnswers { .. }
        | Check::IngressVerdicts
        | Check::IngressAttached { .. }
        | Check::IngressJudged { .. }
        | Check::IngressUncarried { .. }
        | Check::IngressServed { .. }
        | Check::DhcpRestarted { .. }
        | Check::IngressLatePort { .. }
        | Check::IngressVlanRemade { .. }
        | Check::IngressPrivilegeUnheld
        | Check::HardwareSeen { .. }
        | Check::MemoryPeak { .. }
        | Check::Logged(_)
        | Check::ArtefactExists { .. }
        | Check::TimeZoneIs { .. }
        | Check::ConsoleKeymapIs { .. }
        | Check::MachineIdKept
        | Check::UdfMountedReadOnly { .. }
        | Check::WiresEncrypted(_)
        | Check::NoPrivateKeyMaterial { .. }
        | Check::NoLogFiles { .. }
        | Check::DefaultApplication { .. }
        | Check::ManualPage { .. }
        | Check::MountOption { .. }
        | Check::NothingRefused
        | Check::KernelSetting { .. }
        | Check::AnswersAnew { .. }
        | Check::RunWatched { .. }
        | Check::MountsHeld { .. }
        | Check::NothingRaised { .. }
        | Check::LeaseAside(_)
        | Check::ResolvedHere(_)
        | Check::PodsTasks { .. }
        | Check::DevicesTranslated
        | Check::ProfileEnforced { .. }
        | Check::PoolServiceRuns { .. }
        | Check::Steps(_)
        | Check::Act(_)
        | Check::NeighbourTold { .. }
        | Check::WireguardListens { .. }
        | Check::WireguardKeyed { .. }
        | Check::WireguardPeer { .. }
        | Check::IsolationLeakSaid { .. }
        | Check::SocketsAttributed { .. }
        | Check::ListenersDeclared { .. }
        | Check::UnitActive { .. }
        | Check::UnitInactive { .. }
        | Check::UnitSteady { .. }
        | Check::UnitListens { .. }
        | Check::WritesDeclared { .. }
        | Check::Translated { .. }
        | Check::FontScripts { .. } => return None,
    })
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

/// The content a page's request carries, as its claim says it -- `body`,
/// with its bytes in base64 where `atomos test` filled them in -- written
/// to `file` for curl to read; and why it cannot be asked where the bytes
/// are no base64.
fn carried<'a>(body: Option<&'a Body>, file: &'a Path) -> Result<Carried<'a>, String> {
    let Some(body) = body else {
        return Ok(Carried::Nothing);
    };
    let Some(content) = &body.content else {
        return Ok(Carried::Uncarried);
    };
    let bytes = atomos_cryptography::base64::decode(content)
        .map_err(|_| "the request's content is no base64".to_owned())?;
    std::fs::write(file, bytes)
        .map_err(|error| format!("writing {}: {}", file.display(), atomos_error::said(&error)))?;
    Ok(Carried::Body(body.media_type, file))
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
        Check::Exposed { answered: true, .. } => Some(Asker::Scanner),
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
/// asked for waits for the service that names the leases, and the names of
/// a network one after the other, fifteen seconds each then, were the next
/// (stage 3 at 4ddb22d9 and at c4329a0a: three of them, forty-five seconds
/// of every round). The names after the scans, never beside them: a name
/// refused is proven by a time -- not given within the fifteen seconds the
/// service that names the leases takes -- and a scan beside it loads the
/// machine that service runs on, so that a name given late would read as
/// refused (measurement 0342). Each asked `afresh` where so asked, as
/// [`Prober::answered`] asks it.
fn answered_beside_each_other(
    prober: &Prober,
    claims: &[&Claim],
    afresh: bool,
) -> Vec<Option<(Answer, Timed)>> {
    let planned = Lanes::of(claims);
    let mut answers: Vec<Option<(Answer, Timed)>> = vec![None; claims.len()];
    let ask = |index: usize| prober.answered_timed(claims[index], afresh);
    asked_in_lanes(&ask, &planned.askers, &mut answers);
    asked_in_lanes(&ask, &planned.names, &mut answers);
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

/// The claims at `lanes`' indices asked by `ask`, each lane's one after
/// another and the lanes beside each other, and each answer put at its
/// claim's index in `answers`. A lane that panicked is a panic of the
/// round's, as it was when the round asked on one thread.
fn asked_in_lanes(
    ask: &(impl Fn(usize) -> Option<(Answer, Timed)> + Sync),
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
/// the network's resolver -- a claim that waits for the service that names
/// the leases, from hardware addresses its own (the configuration's
/// `ASKING`, and its witness's, [`hardware::witness`]), and nothing of
/// another claim's.
fn named(claim: &Claim) -> bool {
    matches!(
        claim.check,
        Check::NameRefused { .. } | Check::NamesReloaded { .. }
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
        |claim, answer, before| {
            let took = took.borrow().get(claim.id.as_str()).cloned();
            let took = took.unwrap_or_default();
            said_probed(prober, claim, (answer, before), &took, transcript);
        },
    );

    let failed = answers.iter().filter(|(_, answer)| answer.fails()).count();
    transcript.say(&format!(
        "TESTD probed summary {} answered, {failed} failed",
        answers.len() - failed
    ));
}

/// The prober's answer to `claim`, asking it having taken `took`, said on
/// its line with the network it was asked from and what came `before` it
/// while the machine settled ([`settling::held_after`]) -- after the
/// prober's own state in each namespace it stands in, where the claim failed
/// asked from a network ([`beside`]) -- said into `transcript`.
fn said_probed(
    prober: &Prober,
    claim: &Claim,
    (answer, before): (&Answer, &str),
    took: &Timed,
    transcript: &crate::transcript::Transcript,
) {
    for line in probed_lines(
        prober,
        claim,
        (answer, took, crate::answer::now(), before),
        beside::run,
    ) {
        transcript.say(&line);
    }
}

/// What the prober says of `claim`, its answer, how long asking it took and
/// what its host took meanwhile, when it was given, and what came before it
/// while the machine settled: the answer's line, after the prober's own
/// state, read by `run`, where the claim failed asked from a network.
fn probed_lines(
    prober: &Prober,
    claim: &Claim,
    (answer, took, at, before): (&Answer, &Timed, u64, &str),
    run: impl Fn(&[&str]) -> Result<String, String>,
) -> Vec<String> {
    let from = prober.asked_from(claim);
    let mut lines = if answer.fails() && from.is_some() {
        beside::said(prober.sides.iter().map(|side| side.namespace.as_str()), run)
    } else {
        Vec::new()
    };
    lines.push(answer.line_after(
        atomos_test_answer::Speaker::Prober,
        claim,
        (from, took.took, at),
        &took.hosted,
        before,
    ));
    lines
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

/// What became of what a line asked of the prober's leases, `asked`, as
/// the prober says it: a disturbance's `lease` ([`said_answering`]), or the
/// wait for one lost (`lost`, [`said_lost`]).
fn said_leased(prober: &mut Prober, asked: crate::asked::Leased) -> String {
    match asked {
        crate::asked::Leased::Answering(leasing) => said_answering(prober, leasing),
        crate::asked::Leased::Lost(network) => said_lost(prober, &network),
    }
}

/// What became of a disturbance's `lease`: the prober's leases from now
/// on carry the routes `leasing` says -- on a way out aimed past the
/// tunnels it stands for, or none; on a network that is no way out its
/// hostile set or its site alone --; the line said of it with its word,
/// and after a tab why nothing was done.
fn said_answering(prober: &mut Prober, leasing: crate::dhcp::Leasing) -> String {
    let word = leasing.word();
    match prober.leasing(leasing) {
        Ok(0) => format!("TESTD probed lease {word}\tthe prober serves no DHCP"),
        Ok(_) => format!("TESTD probed lease {word}"),
        Err(why) => format!("TESTD probed lease {word}\t{why}"),
    }
}

/// What became of the wait for the machine to lose its lease on `network`
/// ([`Prober::lost`]): the line said of it ([`lost_said`]).
fn said_lost(prober: &Prober, network: &str) -> String {
    lost_said(network, prober.lost(network))
}

/// The line said of the wait for the machine to lose its lease on
/// `network`, which `came` to it: `TESTD probed lost <network>`, and after
/// a tab why it was not lost.
fn lost_said(network: &str, came: Result<(), String>) -> String {
    match came {
        Ok(()) => format!("TESTD probed lost {network}"),
        Err(why) => format!("TESTD probed lost {network}\t{why}"),
    }
}

/// Where the prober is to stand, read from what it was `handed`: the sides
/// its wires stand it on, the world beyond its ways out, and the devices it
/// joins as -- or the first thing that could not be read, beginning with
/// what the prober could not write as it read what it was handed
/// ([`written_into`]).
fn laid_out(handed: &Handed) -> Result<(Vec<Side>, world::Beyond, Vec<Device>), String> {
    handed.written.clone()?;
    let networks = networks(&handed.networks)?;
    let wires = wires(&handed.wires)?;
    let beyond = world(&handed.world)?;
    let mut sides = plan(&networks, &wires, &provided(&handed.provided)?)?;
    at_the_gateways(&mut sides, &beyond.gateways);
    let devices = devices(&handed.devices, &networks, &beyond.tunnels)?;
    Ok((sides, beyond, devices))
}

/// Does what a `command` heard on its line asks of the prober, and returns
/// the line it says for it, where it says one: runs a round of its own of
/// `claims` ([`asked_round`]) -- the machine after something was done to it,
/// `rounds` counted, its lines said into `transcript` as they are answered,
/// settled by `clock` -- moves the machine ([`Prober::moved`]), takes a
/// disturbance's servers away or gives them back ([`Prober::served`]), aims
/// its leases' routes or waits for a lease lost ([`said_leased`]), or
/// asks one claim again ([`said_again`]): afresh, what the machine broke,
/// asked while it is broken, and asked again once it is mended, or a
/// certificate's horizon judged past its end (docs/boot/testd.md, "Asked on
/// its line"). What is the daemon's own to do on its line, it leaves alone.
fn done_on_its_line(
    prober: &mut Prober,
    (claims, rounds): (&[Claim], &mut usize),
    command: crate::asked::Command,
    (clock, transcript): (
        &impl atomos_monotonic::Clock,
        &crate::transcript::Transcript,
    ),
) -> Option<String> {
    let (id, when) = match command {
        crate::asked::Command::Round => {
            *rounds += 1;
            transcript.say(&format!("TESTD probed round {rounds}"));
            asked_round(prober, claims, clock, true, transcript);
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
        crate::asked::Command::Lease(asked) => {
            return Some(said_leased(prober, asked));
        }
        crate::asked::Command::Ask(id) => (id, tls::When::Now),
        crate::asked::Command::Beyond(id) => (id, tls::When::Beyond),
        _ => return None,
    };
    Some(said_again(prober, claims, &id, when))
}

/// The claims handed, the claims file's `contents`: every one, which the
/// prober stands ready for -- it listens on each port a route is let
/// through on, and crosses a route narrowed to ports on one of them,
/// whichever of the route's claims the run asks -- and those it asks,
/// without the ones the run left out, `left_out` (Q-187). A route whose
/// ports were left out is crossed on a port it lets through all the same,
/// never on the echo port it drops.
fn stood_for_and_asked(contents: &str, left_out: &str) -> (Vec<Claim>, Vec<Claim>) {
    let (every, _) = atomos_test_world::claim::read(contents);
    let mut asked = every.clone();
    atomos_test_world::claim::leave_out(&mut asked, left_out);
    (every, asked)
}

/// Stand on the wires and answer every claim that is asked from a network,
/// printing each answer as the daemon prints its own, after `probed` -- and
/// then stay there, the world the machine asks, until stopped: asked again on
/// its line, where it has one ([`done_on_its_line`]). False where it could not stand on
/// them. Each line said into `transcript`.
pub(crate) fn run_handed(handed: &Handed, transcript: &crate::transcript::Transcript) -> bool {
    let (every, claims) = stood_for_and_asked(&handed.claims, &handed.left_out);
    let secrets = (
        handed.clock.as_str(),
        handed.authority.as_str(),
        handed.provider.as_str(),
        handed.logins.as_str(),
    );
    let prober = laid_out(handed).and_then(|(sides, beyond, devices)| {
        Prober::up(sides, &every, &beyond, secrets, devices, transcript)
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
    let mut rounds = 1;
    crate::asked::serve(None, |command| {
        let said = done_on_its_line(
            &mut prober,
            (&claims, &mut rounds),
            command,
            (&atomos_monotonic::Monotonic, transcript),
        );
        if let Some(said) = said {
            transcript.say(&said);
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

/// What the prober says of the claim `id` of `claims`, asked once more
/// and afresh on its line: what the machine broke, or mended, since it was
/// last asked -- or, [`tls::When::Beyond`], a certificate's horizon judged
/// one second past the last instant it lasts, as the breaking run asks it
/// (`beyond <id>`), where only a `tls` claim with a horizon is asked.
fn said_again(prober: &Prober, claims: &[Claim], id: &str, when: tls::When) -> String {
    let answered = atomos_test_world::claim::by_id(claims, id).and_then(|claim| {
        let answer = match when {
            tls::When::Now => prober.answered_again(claim, true),
            tls::When::Beyond => Some(prober.watch.timed(|| prober.asked_beyond(claim))),
        };
        Some((claim, answer?))
    });
    match answered {
        Some((claim, (answer, took))) => answer.line(
            atomos_test_answer::Speaker::Prober,
            claim,
            (prober.asked_from(claim), took.took, crate::answer::now()),
            &took.hosted,
        ),
        None => atomos_test_answer::Answer {
            reason: "not asked: no claim of the prober's".to_owned(),
            at: Some(crate::answer::now()),
            ..atomos_test_answer::Answer::new(
                atomos_test_answer::Speaker::Prober,
                atomos_test_answer::Verdict::Failed,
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
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
)]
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

/// Each packet `socket` is handed, given to `each` until it says it was the
/// last wanted -- or until `until`, once nothing more has come, or until the
/// socket is shut for reading and what was queued is read: whether one was.
/// Every wait is `poll`'s, with what is left until `until`. A packet is
/// never empty: a read of nothing is the socket's end (shutdown(2)), which
/// `poll` says ready at every ask after, so the wait ends there.
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
pub(super) fn handed_until(
    socket: impl std::os::fd::AsFd,
    until: std::time::Instant,
    mut each: impl FnMut(&[u8]) -> bool,
) -> Result<bool, std::io::Error> {
    use atomos_syscall::event::{PollFd, PollFlags, poll};
    use atomos_syscall::net::RecvFlags;
    use atomos_syscall::time::Timespec;

    let mut packet = vec![0_u8; usize::from(u16::MAX)];
    loop {
        let left = until.saturating_duration_since(std::time::Instant::now());
        let timeout = Timespec::from(left);
        let mut ready = [PollFd::new(&socket, PollFlags::IN)];
        let woke = poll(&mut ready, Some(&timeout))?;
        if woke > 0 {
            let (_, length) =
                atomos_syscall::net::recv(&socket, &mut packet[..], RecvFlags::empty())?;
            if length == 0 {
                return Ok(false);
            }
            if each(&packet[..length]) {
                return Ok(true);
            }
        }
        // Nothing more came, and no time is left: what had come is read.
        if woke == 0 && left.is_zero() {
            return Ok(false);
        }
    }
}

#[cfg(test)]
mod tests;
