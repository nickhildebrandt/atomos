// SPDX-License-Identifier: Apache-2.0

//! The XDP ingress program asked of the kernel that runs it (decision
//! 0086): `xdp-verdicts`, `xdp-attached`, `xdp-judged` and
//! `xdp-uncarried`, whose breaker is the daemon's own commands `xdp-carry`
//! and `xdp-uncarry`; and the units
//! around it -- each network's Kea serving what the program protects,
//! `xdp-served`, on its own interface alone across a stop and a start,
//! `dhcp-restarted`, after a card plugged in, `xdp-late-port`, and after a
//! VLAN made again, `xdp-vlan-remade` -- and no process left holding the
//! right to load it, `bpf-unheld` (docs/boot/testd.md). A network's Kea
//! held back where the program does not protect is no claim's: `held-back`,
//! a command of the daemon's, asks it in the QEMU test of the gateway alone.
//! Nor is a card of a bond plugged in again, judged by a unit of its own
//! first while the kernel refuses the unit's run: `card-returned`, a
//! command of the daemon's, asks it in the QEMU test of the router alone.
//!
//! `xdp-verdicts` and `xdp-attached` load the image's object themselves, an
//! instance with maps of its own, through `atomos-ingress`'s own loader: the
//! kernel's tag of what it loads is the tag of the image's program, and its
//! verdicts on frames the daemon makes are the program's.
//!
//! - [`frames`]: the frames, and a server's answer known when one is seen.
//! - `borrowed`: what a flood that borrows a neighbour's address costs the
//!   neighbour once it ends, measured as part of `xdp-verdicts`.
//! - `units`: what the checks of the units ask of the machine, and how they
//!   pace themselves.
//! - `served`, `held`, `restarted`, `late`, `returned`, `remade`, `judged`
//!   and `unheld`: those checks.
//! - `stopped`: runs of the program stopped and continued while they run,
//!   in a process of their own -- what `atomos_ingress::xdp::runs` relies
//!   on, asked as part of `xdp-verdicts`.
//! - `uncarried`: a DHCP message tagged for a VLAN the port does not
//!   carry, run through the live program, and its breaker's entries in the
//!   live table -- asked through `atomos-ingress`'s loader, under a
//!   directory of pins it is handed.
//! - `kernel`: the kernel and the units asked, the one file here that asks
//!   them otherwise.

mod borrowed;
pub(crate) mod frames;
mod held;
mod judged;
mod kernel;
mod late;
mod remade;
mod restarted;
mod returned;
mod served;
mod stopped;
mod uncarried;
mod unheld;
mod units;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_ingress::xdp::loader::source;
use atomos_ingress_definition::budgets::{self, Budget, Class, Scope};
use atomos_ingress_definition::layout::{COMPILER, OBJECT};
use atomos_ingress_definition::protected::{REFUSED, read_refusal};

use crate::answer::Answer;
use frames::{
    ACK, FIN, SYN, announcement, arp_request, claiming, discovery, from_port, hardware_length,
    headed, made_up, segment, sent_from, serviced, tagged, to_a_client, to_port, unicast_discovery,
};

/// The kernel's verdict that drops a frame (`XDP_DROP`).
pub(crate) const DROP: u32 = 1;
/// And the one that lets it through (`XDP_PASS`).
pub(crate) const PASS: u32 = 2;

/// How often a frame is run to measure what it costs.
pub(crate) const MEASURED: u32 = 100_000;

/// The interface every frame is run as arriving on: the loopback's, the one
/// interface every machine's kernel has. `BPF_PROG_TEST_RUN` looks the
/// index a frame arrives on up and refuses one no interface has (`ENODEV`).
pub(crate) const LOOPBACK: u32 = 1;

/// A VLAN of the instance's, by its number.
pub(crate) const VLAN: u16 = 30;

/// The number of the instance's network that arrives untagged on the port.
pub(crate) const PORT_NETWORK: u32 = 1;

/// And of the one that arrives tagged for [`VLAN`] there.
pub(crate) const VLAN_NETWORK: u32 = 2;

/// What a run of frames came to on an instance of its own: each frame's
/// verdict and the mean time of its runs, the records the program holds of
/// each class's sources after, by their keys, how long the run took, and
/// how often the kernel cut a run short, each made again
/// (`atomos_ingress::xdp::runs`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Ran {
    /// Each frame's verdict, and what a run of it cost.
    pub(crate) verdicts: Vec<(u32, Duration)>,
    /// The records of each class, in [`Class::ALL`]'s order.
    pub(crate) records: Vec<BTreeSet<[u8; 12]>>,
    /// How long the run took.
    pub(crate) took: Duration,
    /// How often the kernel cut a run of a frame's short.
    pub(crate) interruptions: u32,
}

/// What the daemon asks of the kernel about the program, or a test's
/// stand-in.
pub(crate) trait Kernel {
    /// The tag the kernel gives the image's object, loaded afresh.
    ///
    /// # Errors
    ///
    /// Why it is not loaded.
    fn tag(&mut self) -> Result<u64, String>;

    /// The SHA-256 of the image's object, in hexadecimal.
    ///
    /// # Errors
    ///
    /// Why it is not read.
    fn digest(&mut self) -> Result<String, String>;

    /// The port of `interface`, by its name: the interface itself, or the
    /// one a VLAN's interface is on.
    ///
    /// # Errors
    ///
    /// Why it is not known: the interface is not there.
    fn port(&mut self, interface: &str) -> Result<String, String>;

    /// The interfaces a network whose port is `port` is judged on, each
    /// with its index: the port itself, or -- a bond -- each of its cards,
    /// which the kernel hands the bond a frame from with its VLAN tag taken
    /// off already.
    ///
    /// # Errors
    ///
    /// Why they are not known.
    fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String>;

    /// The live program -- the one pinned, on its live tables -- run once on
    /// `frame` arriving on the interface `at`, and every class's records
    /// after, in [`Class::ALL`]'s order.
    ///
    /// # Errors
    ///
    /// Why the kernel did not run it.
    fn tried(&mut self, frame: &[u8], at: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String>;

    /// What `ip -details link show dev <interface>` says.
    ///
    /// # Errors
    ///
    /// Why it says nothing.
    fn shown(&mut self, interface: &str) -> Result<String, String>;

    /// Why the kernel refused the run of the card's unit whose card has the
    /// index `card`, as the unit states it while it lasts
    /// ([`atomos_ingress_definition::protected::CARDS`]); none where no
    /// unit states a refusal of it.
    ///
    /// # Errors
    ///
    /// Why the statements are not read.
    fn refused(&mut self, card: u32) -> Result<Option<String>, String>;

    /// Each frame run as often as it says, in order, as arriving on
    /// [`LOOPBACK`], on an instance of the image's program of its own,
    /// loaded afresh: every protection set for the network that arrives
    /// tagged for [`VLAN`] on the loopback, [`VLAN_NETWORK`], and -- where
    /// `untagged` -- for the one that arrives untagged there,
    /// [`PORT_NETWORK`]; `known` holding a lease on each.
    ///
    /// # Errors
    ///
    /// Why the kernel did not run it.
    fn verdicts(
        &mut self,
        known: &[[u8; 6]],
        untagged: bool,
        frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
    ) -> Result<Ran, String>;

    /// `frame` run in a process of its own, on an instance of the image's
    /// program loaded there afresh as [`Kernel::verdicts`] loads it, while
    /// the daemon stops and continues the process ([`stopped`]).
    ///
    /// # Errors
    ///
    /// Why the runs were not made.
    fn stopped(&mut self, frame: &[u8]) -> Result<stopped::Stopped, String>;
}

/// [`stopped::COMMAND`]: this daemon again, making the runs it is told on
/// `frame`, until its standard input ends.
///
/// # Errors
///
/// Why the runs could not be made.
pub(crate) fn stopped_runs(frame: &[u8]) -> Result<(), String> {
    kernel::stopped_runs(frame)
}

/// The command [`stopped_runs`] answers to.
pub(crate) const STOPPED_RUNS: &str = stopped::COMMAND;

/// The program held back from the interface `arguments` name by the
/// script they hand, and released by the other (`held`): asked by the QEMU
/// test of the gateway alone, never by a claim.
///
/// # Errors
///
/// How it is called, where `arguments` are not an interface and two
/// scripts, or what was not as it is to be.
pub(crate) fn held_back(arguments: &[String]) -> Result<(), String> {
    held::verb(arguments, &mut kernel::Machine)
}

/// The command [`held_back`] answers to.
pub(crate) const HELD_BACK: &str = held::COMMAND;

/// A card of a bond plugged in again, judged by its own unit -- first while
/// the kernel refuses the unit's run, then with nothing refused -- for the
/// network, its number, its VLAN and the card's socket `arguments` name
/// (`returned`): asked by the QEMU test of the router alone, never by a
/// claim.
///
/// # Errors
///
/// How it is called, where `arguments` are not an interface, a number, a
/// VLAN and a socket, or what was not as it is to be.
pub(crate) fn card_returned(arguments: &[String]) -> Result<(), String> {
    returned::verb(arguments, &mut kernel::Machine, &mut kernel::Machine)
}

/// The command [`card_returned`] answers to.
pub(crate) const CARD_RETURNED: &str = returned::COMMAND;

/// The entry of a VLAN the port does not carry made in the live program's
/// table, on every interface the network the arguments name arrives on
/// (`uncarried`): `ingress:uncarried`'s breaker.
pub(crate) const CARRY: &str = uncarried::CARRY;

/// That entry taken away again: the breaker's mending.
pub(crate) const UNCARRY: &str = uncarried::UNCARRY;

/// Every command of the ingress program's that reads its own words,
/// [`verb`] runs each; [`STOPPED_RUNS`] is handed its frame as the tree
/// reads it.
pub(crate) const VERBS: [&str; 4] = [HELD_BACK, CARD_RETURNED, CARRY, UNCARRY];

/// The live program's table under its pins' directory.
fn pinned() -> uncarried::Pinned<'static> {
    uncarried::Pinned {
        pins: Path::new(atomos_ingress_definition::layout::PINS),
    }
}

/// The command `verb` run with `arguments`: [`HELD_BACK`],
/// [`CARD_RETURNED`], [`CARRY`] or [`UNCARRY`], each as its own function
/// runs it.
///
/// # Errors
///
/// What the command failed with; a `verb` that is none of [`VERBS`] is
/// said as such.
pub(crate) fn verb(verb: &str, arguments: &[String]) -> Result<(), String> {
    match verb {
        HELD_BACK => held_back(arguments),
        CARD_RETURNED => card_returned(arguments),
        CARRY | UNCARRY => uncarried::verb(
            verb == CARRY,
            arguments,
            &mut kernel::Machine,
            &mut pinned(),
        ),
        other => Err(format!("{other} is no command of the ingress program's")),
    }
}

/// The claims about the ingress program, answered: none where `kind` is
/// none of them.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match kind {
        restarted::KIND => restarted::about(fields, &mut kernel::Machine),
        served::KIND => served::about(fields, &mut kernel::Machine),
        late::KIND => late::about(fields, &mut kernel::Machine, &mut kernel::Machine),
        remade::KIND => remade::about(fields, &mut kernel::Machine, &mut kernel::Machine),
        judged::KIND => judged::about(fields, &mut kernel::Machine),
        uncarried::KIND => uncarried::about(fields, &mut kernel::Machine, &mut pinned()),
        unheld::KIND => unheld::about(fields, &mut kernel::Machine),
        "xdp-verdicts" | "xdp-attached" => about_with(
            kind,
            fields,
            &mut kernel::Machine,
            &atomos_monotonic::Monotonic,
        ),
        _ => None,
    }
}

/// [`about`], asking `asked`, what it paces paced by `clock`.
fn about_with(
    kind: &str,
    fields: &[&str],
    asked: &mut dyn Kernel,
    clock: &dyn atomos_monotonic::Clock,
) -> Option<Answer> {
    Some(match (kind, fields) {
        ("xdp-verdicts", []) => verdicts(asked, clock),
        ("xdp-attached", [interface]) => attached(interface, asked),
        _ => return None,
    })
}

/// A run of frames on an instance of its own, whether the port carries a
/// network untagged there, the clients that hold a lease there, the verdict
/// each frame is to get -- none where any will do -- and the sources whose
/// records of the port's network it is to keep.
struct Scenario {
    /// What it shows, for a failure to say.
    name: &'static str,
    /// Whether the port carries [`PORT_NETWORK`] untagged beside the
    /// [`VLAN`].
    untagged: bool,
    /// The clients that hold a lease.
    known: Vec<[u8; 6]>,
    /// The frames, each with the verdict it is to get.
    frames: Box<dyn Iterator<Item = (Vec<u8>, Option<u32>)>>,
    /// The sources, by class, whose records the run keeps.
    kept: Vec<(Class, [u8; 6])>,
}

/// An address of TEST-NET-1 (RFC 5737), the sender of what is to pass.
const SENDER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

/// An address of the machine's, which frames are sent to.
const OWN: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

/// The hardware address of the client that holds a lease.
const CLIENT: [u8; 6] = [0x02, 0, 0, 0, 0, 0x2a];

/// A host whose broadcasts are recorded before a flood.
const HOST: [u8; 6] = [0x02, 0, 0, 0, 0, 0x2b];

/// How many made-up sources each flood of the last scenario has: more than
/// four times the largest table, so that a table filled by every frame
/// would have turned over four times.
pub(crate) const FLOODED: u32 = 300_000;

/// The `index`th made-up hardware address of the flood marked `mark`.
fn made_up_by(mark: u8, index: u32) -> [u8; 6] {
    let [a, b, c, d] = index.to_be_bytes();
    made_up([mark, 0x5e, a, b, c, d])
}

/// Frames, each to get `verdict`.
fn each(frames: Vec<(Vec<u8>, u32)>) -> Box<dyn Iterator<Item = (Vec<u8>, Option<u32>)>> {
    Box::new(
        frames
            .into_iter()
            .map(|(frame, verdict)| (frame, Some(verdict))),
    )
}

/// The newcomers' burst per port: what a port lets in at once.
fn newcomers_at_once() -> u32 {
    let rate = budgets::rate(Budget {
        class: Class::Newcomer,
        scope: Scope::Port,
    });
    rate.map_or(0, |rate| u32::try_from(rate.burst).unwrap_or(u32::MAX))
}

/// The ruleset's early drops, and what is none: a martian, a reserved and
/// an unspecified source, TCP flags no stack sends, the same behind a tag
/// for a VLAN of none of the machine's and behind a priority tag, a
/// client's DHCP messages, and IPv4 headers the stack refuses -- of version
/// 6, or of four words -- whatever they carry.
fn early() -> Vec<(Vec<u8>, u32)> {
    let martian = Ipv4Addr::LOCALHOST;
    vec![
        (segment(CLIENT, (martian, OWN), SYN), DROP),
        (
            segment(CLIENT, (Ipv4Addr::new(240, 0, 0, 1), OWN), SYN),
            DROP,
        ),
        (segment(CLIENT, (Ipv4Addr::UNSPECIFIED, OWN), SYN), DROP),
        (segment(CLIENT, (SENDER, OWN), 0), DROP),
        (segment(CLIENT, (SENDER, OWN), SYN | FIN), DROP),
        (segment(CLIENT, (SENDER, OWN), FIN), DROP),
        (segment(CLIENT, (SENDER, OWN), SYN), PASS),
        (segment(CLIENT, (SENDER, OWN), ACK), PASS),
        (segment(CLIENT, (SENDER, OWN), FIN | ACK), PASS),
        // Tagged for a VLAN that is none of the machine's: the port's.
        (tagged(&segment(CLIENT, (martian, OWN), SYN), 10), DROP),
        (tagged(&segment(CLIENT, (SENDER, OWN), SYN), 10), PASS),
        // A priority tag: read behind.
        (tagged(&segment(CLIENT, (martian, OWN), SYN), 0), DROP),
        (tagged(&segment(CLIENT, (SENDER, OWN), SYN), 0), PASS),
        (discovery(CLIENT, 1), PASS),
        // A client's message from the unspecified address to its server.
        (unicast_discovery(CLIENT, 2, OWN), PASS),
        (headed(&segment(CLIENT, (SENDER, OWN), SYN), 6, 5), DROP),
        (headed(&discovery(CLIENT, 3), 4, 4), DROP),
    ]
}

/// What the program is asked: the ruleset's early drops and what is not
/// one, a client with a lease beyond its budget, newcomers beyond theirs
/// and never made known by being seen again, a VLAN's frames judged on its
/// port as the VLAN's -- behind a tag within its tag as well -- a client's
/// source borrowed to ask for others, messages to a server from any port,
/// messages to a server tagged for a VLAN the port does not carry
/// ([`not_carried_scenarios`]), and a flood of made-up sources that keeps
/// every record there was.
fn scenarios() -> Vec<Scenario> {
    // Five at once, and the sixth beyond.
    let client = (0..6)
        .map(|index| {
            (
                discovery(CLIENT, index),
                if index < 5 { PASS } else { DROP },
            )
        })
        .collect();
    // Four at once from one newcomer, and the fifth beyond.
    let one_newcomer = (0..5)
        .map(|index| {
            (
                discovery(made_up_by(0x0a, 0), index),
                if index < 4 { PASS } else { DROP },
            )
        })
        .collect();
    // A port's newcomers at once and four more, then each of them again:
    // none is let through for having been seen.
    let burst = newcomers_at_once();
    let twice = (0..2)
        .flat_map(|round| {
            (0..burst + 4).map(move |index| {
                (
                    discovery(made_up_by(0x0e, index), index),
                    if round == 0 && index < burst {
                        PASS
                    } else {
                        DROP
                    },
                )
            })
        })
        .collect();
    vec![
        Scenario {
            name: "the early drops",
            untagged: true,
            known: Vec::new(),
            frames: each(early()),
            kept: Vec::new(),
        },
        Scenario {
            name: "a client with a lease",
            untagged: true,
            known: vec![CLIENT],
            frames: each(client),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a newcomer's own budget",
            untagged: true,
            known: Vec::new(),
            frames: each(one_newcomer),
            kept: vec![(Class::Newcomer, made_up_by(0x0a, 0))],
        },
        Scenario {
            name: "newcomers seen twice",
            untagged: true,
            known: Vec::new(),
            frames: each(twice),
            kept: Vec::new(),
        },
        Scenario {
            name: "a VLAN judged on its port",
            untagged: true,
            known: vec![CLIENT],
            frames: each(on_the_vlan(burst)),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a tag within a VLAN's tag",
            untagged: true,
            known: vec![CLIENT],
            frames: each(tagged_twice(burst)),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a client's source borrowed",
            untagged: true,
            known: vec![CLIENT],
            frames: each(borrowed()),
            kept: vec![(Class::Newcomer, CLIENT), (Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a server's port asked from any other",
            untagged: true,
            known: vec![CLIENT],
            frames: each(from_any_port()),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
    ]
    .into_iter()
    .chain(not_carried_scenarios())
    .chain([flood()])
    .collect()
}

/// Frames tagged for a VLAN the port does not carry, on a port that
/// carries a network untagged and on one that carries the [`VLAN`] alone.
fn not_carried_scenarios() -> [Scenario; 2] {
    [
        Scenario {
            name: "a VLAN the port does not carry",
            untagged: true,
            known: vec![CLIENT],
            frames: each(not_carried()),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a VLAN the port does not carry, on a port of no untagged network",
            untagged: false,
            known: vec![CLIENT],
            frames: each(not_carried_beside_no_untagged()),
            kept: Vec::new(),
        },
    ]
}

/// A VLAN no network of the instance's is on, the one the tests of tags
/// within tags use.
const UNCARRIED: u16 = 99;

/// The VLANs no network of the instance's is on: [`UNCARRIED`], and the
/// highest an 802.1Q tag names.
const NOT_CARRIED: [u16; 2] = [UNCARRIED, 4094];

/// Frames tagged for a VLAN the port carries for no network, each a DHCP
/// message dropped -- to a server, from a client's port or any other, and
/// behind a priority tag or with the [`VLAN`]'s tag within, and a server's
/// answer to a client -- and an LLDP announcement dropped; and each other
/// frame -- a segment, a martian's, a datagram to another port, a broadcast
/// -- judged as `untagged` frames are on the port. Then the same behind a
/// service tag of 802.1ad's numbered as the [`VLAN`], which names no VLAN
/// device the kernel finds: its DHCP messages and its announcement
/// dropped, and the rest judged as the port's, a martian's among them.
fn not_carried_each(untagged: bool) -> Vec<(Vec<u8>, u32)> {
    let vlan = VLAN;
    let ordinary = segment(CLIENT, (SENDER, OWN), SYN);
    let martian = segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN);
    let twice = |frame: &[u8], inner: u16, outer: u16| tagged(&tagged(frame, inner), outer);
    // The port's own network's early drop, or no network's to judge.
    let early = if untagged { DROP } else { PASS };
    NOT_CARRIED
        .into_iter()
        .flat_map(|other| {
            [
                (tagged(&discovery(CLIENT, 1), other), DROP),
                (
                    tagged(&from_port(&discovery(made_up_by(0x70, 0), 2), 1234), other),
                    DROP,
                ),
                (twice(&discovery(CLIENT, 3), other, 0), DROP),
                (twice(&discovery(CLIENT, 4), vlan, other), DROP),
                (tagged(&to_a_client(&discovery(CLIENT, 5)), other), DROP),
                (twice(&to_a_client(&discovery(CLIENT, 6)), other, 0), DROP),
                (tagged(&announcement(HOST), other), DROP),
                (tagged(&ordinary, other), PASS),
                (tagged(&martian, other), early),
                (tagged(&to_port(&discovery(CLIENT, 7), 69), other), PASS),
                (tagged(&arp_request(HOST), other), PASS),
            ]
        })
        .chain([
            (serviced(&discovery(CLIENT, 8), vlan), DROP),
            (serviced(&to_a_client(&discovery(CLIENT, 9)), vlan), DROP),
            (serviced(&announcement(HOST), vlan), DROP),
            (serviced(&ordinary, vlan), PASS),
            (serviced(&martian, vlan), early),
        ])
        .collect()
}

/// [`not_carried_each`] on a port that carries a network untagged; then
/// more of the client's discoveries tagged so than its five at once,
/// dropped, and the port's own network untouched by them -- its client's
/// five at once let through and not a sixth -- and a tag within the
/// [`VLAN`]'s tag still read through.
fn not_carried() -> Vec<(Vec<u8>, u32)> {
    let ordinary = segment(CLIENT, (SENDER, OWN), SYN);
    not_carried_each(true)
        .into_iter()
        .chain((0..6).map(|index| (tagged(&discovery(CLIENT, index), UNCARRIED), DROP)))
        .chain((0..6).map(|index| {
            (
                discovery(CLIENT, index),
                if index < 5 { PASS } else { DROP },
            )
        }))
        .chain([(tagged(&tagged(&ordinary, UNCARRIED), VLAN), PASS)])
        .collect()
}

/// [`not_carried_each`] on a port that carries the [`VLAN`] alone; while a
/// frame of no tag -- or of a priority tag alone -- is no network's of the
/// machine's on the port and passes, a martian's and a discovery among
/// them, and the [`VLAN`]'s client is let through.
fn not_carried_beside_no_untagged() -> Vec<(Vec<u8>, u32)> {
    let martian = segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN);
    not_carried_each(false)
        .into_iter()
        .chain([
            (martian.clone(), PASS),
            (tagged(&martian, 0), PASS),
            (discovery(CLIENT, 2), PASS),
            (tagged(&discovery(CLIENT, 3), VLAN), PASS),
            (tagged(&martian, VLAN), DROP),
        ])
        .collect()
}

/// A VLAN's frames, judged on its port by the VLAN's budgets: a client's
/// five at once and not a sixth, a port's `burst` of newcomers at once and
/// not one more -- and the port's own budgets untouched by them.
fn on_the_vlan(burst: u32) -> Vec<(Vec<u8>, u32)> {
    let vlan = VLAN;
    (0..6)
        .map(|index| {
            (
                tagged(&discovery(CLIENT, index), vlan),
                if index < 5 { PASS } else { DROP },
            )
        })
        .chain([(discovery(CLIENT, 9), PASS)])
        .chain((0..=burst).map(|index| {
            (
                tagged(&discovery(made_up_by(0x30, index), index), vlan),
                if index < burst { PASS } else { DROP },
            )
        }))
        .chain([(discovery(made_up_by(0x31, 0), 0), PASS)])
        .collect()
}

/// Frames of the [`VLAN`] with a tag within its tag, judged as the kernel
/// strips their tags: what the ruleset drops early dropped behind both, a
/// third tag dropped, and the VLAN's newcomers held to its budget however
/// the tag within reads -- a priority tag, a VLAN the machine does not
/// have, or the VLAN's own tag within a priority tag -- while its client
/// keeps its own budget and the port's newcomers theirs.
fn tagged_twice(burst: u32) -> Vec<(Vec<u8>, u32)> {
    let vlan = VLAN;
    let twice = |frame: &[u8], inner: u16, outer: u16| tagged(&tagged(frame, inner), outer);
    let ordinary = segment(CLIENT, (SENDER, OWN), SYN);
    let newcomer = |mark: u8, index: u32| discovery(made_up_by(mark, index), index);
    // Hardware addresses, then the tag, then a tag cut short.
    let cut = tagged(
        &[ordinary.get(..12).unwrap_or_default(), &[0x81, 0x00, 0]].concat(),
        vlan,
    );
    let first = [
        (
            twice(&segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN), 0, vlan),
            DROP,
        ),
        (twice(&ordinary, 0, vlan), PASS),
        (tagged(&twice(&ordinary, 0, 0), vlan), DROP),
        (cut, DROP),
        (twice(&discovery(CLIENT, 1), 0, vlan), PASS),
        (twice(&newcomer(0x32, 0), UNCARRIED, vlan), PASS),
        (twice(&newcomer(0x32, 1), vlan, 0), PASS),
    ];
    let rest = (2..burst).map(move |index| (twice(&newcomer(0x32, index), 0, vlan), PASS));
    let beyond = [
        (twice(&newcomer(0x38, 0), 0, vlan), DROP),
        (twice(&newcomer(0x38, 1), UNCARRIED, vlan), DROP),
        (twice(&newcomer(0x38, 2), vlan, 0), DROP),
        (twice(&discovery(CLIENT, 2), 0, vlan), PASS),
        (newcomer(0x34, 0), PASS),
    ];
    first.into_iter().chain(rest).chain(beyond).collect()
}

/// A client's source borrowed to ask for other hardware addresses: a
/// newcomer, held to a newcomer's four at once under that source -- the one
/// that names the client's address with a length no Ethernet address has
/// as well -- while the client asking for itself keeps its own five.
fn borrowed() -> Vec<(Vec<u8>, u32)> {
    (0..5)
        .map(|index| {
            (
                sent_from(&discovery(made_up_by(0x50, index), index), CLIENT),
                if index < 4 { PASS } else { DROP },
            )
        })
        .chain([(hardware_length(&discovery(CLIENT, 7), 16), DROP)])
        .chain((0..5).map(|index| (discovery(CLIENT, index), PASS)))
        .collect()
}

/// Messages to a DHCP server as Kea's packet filter takes them, whatever
/// port they come from and whatever length their IPv4 header claims: from
/// port 1234, from a relay's port 67, and claiming no room for UDP's
/// header, each a newcomer's four at once and not a fifth -- and a client
/// with a lease asking from port 1234 its own five and not a sixth.
fn from_any_port() -> Vec<(Vec<u8>, u32)> {
    // Marks four apart: `made_up` keeps the first byte's upper six bits
    // alone, so that each manner is a source of its own.
    let newcomer = |mark: u8, index: u32| discovery(made_up_by(mark, 0), index);
    let held = |index: u32, burst: u32| if index < burst { PASS } else { DROP };
    (0..5)
        .map(|index| (from_port(&newcomer(0x60, index), 1234), held(index, 4)))
        .chain((0..5).map(|index| (from_port(&newcomer(0x64, index), 67), held(index, 4))))
        .chain((0..5).map(|index| (claiming(&newcomer(0x68, index), 20), held(index, 4))))
        .chain((0..6).map(|index| (from_port(&discovery(CLIENT, index), 1234), held(index, 5))))
        .collect()
}

/// A host's broadcast recorded, then [`FLOODED`] broadcasts and as many
/// discoveries from made-up sources, then the host and a client with a
/// lease again: the client is let through, and the host's record kept.
fn flood() -> Scenario {
    let broadcasts = (0..FLOODED).map(|index| (arp_request(made_up_by(0xb0, index)), None));
    let discoveries = (0..FLOODED).map(|index| (discovery(made_up_by(0xd0, index), index), None));
    Scenario {
        name: "a flood of made-up sources",
        untagged: true,
        known: vec![CLIENT],
        frames: Box::new(
            std::iter::once((arp_request(HOST), Some(PASS)))
                .chain(broadcasts)
                .chain(discoveries)
                .chain(std::iter::once((discovery(CLIENT, 1), Some(PASS)))),
        ),
        kept: vec![(Class::Broadcast, HOST), (Class::Dhcp, CLIENT)],
    }
}

/// The most records a run of `took` may make of `class` on one port: the
/// budget of new records, or the newcomers' port budget, which is theirs.
fn most_records(class: Class, took: Duration) -> u64 {
    let scope = if class == Class::Newcomer {
        Scope::Port
    } else {
        Scope::Record
    };
    budgets::rate(Budget { class, scope }).map_or(u64::MAX, |rate| {
        rate.burst + rate.frames * (took.as_secs() + 1) / rate.seconds
    })
}

/// What a frame that passes and one that is dropped cost: an ordinary
/// segment's and a martian's, each run [`MEASURED`] times.
fn measured() -> Vec<(Vec<u8>, u32)> {
    vec![
        (passing(), MEASURED),
        (segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN), MEASURED),
    ]
}

/// The frame measured to pass, and run stopped: an ordinary segment of the
/// client's, whose verdict no earlier run of it changes.
fn passing() -> Vec<u8> {
    segment(CLIENT, (SENDER, OWN), ACK)
}

/// What is wrong with a scenario's run, if anything: a verdict not the one
/// wanted, a record not kept, or more records than the budgets let make.
fn judged(
    name: &str,
    wanted: &[Option<u32>],
    kept: &[(Class, [u8; 6])],
    ran: &Ran,
) -> Option<String> {
    if ran.verdicts.len() != wanted.len() {
        return Some(format!(
            "{name}: the kernel gave {} verdicts for {} frames",
            ran.verdicts.len(),
            wanted.len()
        ));
    }
    let wrong: Vec<String> = wanted
        .iter()
        .zip(&ran.verdicts)
        .enumerate()
        .filter_map(|(index, (wanted, (verdict, _)))| {
            let wanted = (*wanted)?;
            (wanted != *verdict).then(|| {
                format!(
                    "frame {} {} where {}",
                    index + 1,
                    word(*verdict),
                    word(wanted)
                )
            })
        })
        .collect();
    if !wrong.is_empty() {
        return Some(format!("{name}: {}", wrong.join(", ")));
    }
    let records = |class: Class| ran.records.get(class.number() as usize);
    for (class, hardware) in kept {
        if !records(*class)
            .is_some_and(|records| records.contains(&source(PORT_NETWORK, *hardware)))
        {
            return Some(format!(
                "{name}: the record of the {} source {} is gone",
                class.word(),
                hex(*hardware)
            ));
        }
    }
    for class in [Class::Newcomer, Class::Broadcast, Class::Multicast] {
        let made = records(class).map_or(0, BTreeSet::len) as u64;
        let most = most_records(class, ran.took);
        if made > most {
            return Some(format!(
                "{name}: {made} records of {} sources were made in {} ms, where the budgets let \
                 {most} be made",
                class.word(),
                ran.took.as_millis()
            ));
        }
    }
    None
}

/// A hardware address as people write one.
pub(crate) fn hex(hardware: [u8; 6]) -> String {
    let bytes: Vec<String> = hardware
        .iter()
        .map(|byte| atomos_hexadecimal::encode([*byte]))
        .collect();
    bytes.join(":")
}

/// A hardware address as people write one ([`hex`]) read back: six bytes
/// in hexadecimal, two digits each, separated by colons -- none otherwise.
pub(crate) fn hardware_of(written: &str) -> Option<[u8; 6]> {
    let bytes: Vec<u8> = written
        .split(':')
        .map(|byte| {
            (byte.len() == 2)
                .then(|| u8::from_str_radix(byte, 16).ok())
                .flatten()
        })
        .collect::<Option<_>>()?;
    bytes.try_into().ok()
}

/// `xdp-verdicts`: every scenario's verdicts and records the program's,
/// and what the flood made, what a frame costs and what a borrowed address
/// costs its owner ([`borrowed`], its asking paced by `clock`) said beside.
fn verdicts(asked: &mut dyn Kernel, clock: &dyn atomos_monotonic::Clock) -> Answer {
    let mut flooded = String::new();
    for scenario in scenarios() {
        let mut wanted = Vec::new();
        let mut frames = scenario.frames.map(|(frame, verdict)| {
            wanted.push(verdict);
            (frame, 1)
        });
        let ran = match asked.verdicts(&scenario.known, scenario.untagged, &mut frames) {
            Ok(ran) => ran,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        drop(frames);
        if let Some(why) = judged(scenario.name, &wanted, &scenario.kept, &ran) {
            return Answer::Failed(why);
        }
        let made = |class: Class| {
            ran.records
                .get(class.number() as usize)
                .map_or(0, BTreeSet::len)
        };
        flooded = format!(
            "{} frames from made-up sources made {} records of broadcasters and {} of \
             newcomers in {} ms",
            2 * FLOODED,
            made(Class::Broadcast),
            made(Class::Newcomer),
            ran.took.as_millis()
        );
    }
    let costs = match asked.verdicts(&[], true, &mut measured().into_iter()) {
        Ok(ran) => match ran.verdicts[..] {
            [(PASS, passed), (DROP, dropped)] => format!(
                "a frame passed costs {} ns, a frame dropped {} ns{}",
                passed.as_nanos(),
                dropped.as_nanos(),
                interrupted(ran.interruptions)
            ),
            _ => {
                return Answer::Failed(format!(
                    "the measured frames were given {:?}",
                    ran.verdicts
                ));
            }
        },
        Err(why) => return Answer::Failed(format!("not measured: {why}")),
    };
    let borrowed = match borrowed::measured(asked, clock) {
        Ok(borrowed) => borrowed,
        Err(why) => return Answer::Failed(why),
    };
    let stopping = asked
        .stopped(&passing())
        .map_err(|why| format!("not stopped: {why}"))
        .and_then(|ran| stopped::judged(&ran));
    match stopping {
        Ok(stopped) => Answer::Measured(format!("{costs}; {flooded}; {borrowed}; {stopped}")),
        Err(why) => Answer::Failed(why),
    }
}

/// What the measured runs' interruptions were, said beside their cost:
/// nothing where a signal interrupted none of them.
fn interrupted(interruptions: u32) -> String {
    match interruptions {
        0 => String::new(),
        1 => ", measured again once the kernel cut its run short".to_owned(),
        many => format!(", measured again each of the {many} times the kernel cut a run short"),
    }
}

/// A verdict as a person reads it.
fn word(verdict: u32) -> String {
    match verdict {
        DROP => "dropped".to_owned(),
        PASS => "passed".to_owned(),
        other => format!("given {other}"),
    }
}

/// `xdp-attached`: the program on every interface the network of
/// `interface` is judged on is the image's, and the image's object the one
/// whose digest its compiler record holds.
fn attached(interface: &str, asked: &mut dyn Kernel) -> Answer {
    units::answered(program_on(interface, asked))
}

/// How [`program_on`] names the kernel's refusal of a card's unit's run,
/// before the kernel's reason: the card unjudged, and why.
pub(crate) const REFUSAL_NAMED: &str = "its unit's run was refused by the kernel: ";

/// Why the kernel refused the run of the card's unit whose card has the
/// index `card`, as the unit states it in its directory beneath `cards`
/// ([`REFUSED`]) -- what [`Kernel::refused`] reads in the booted machine's
/// [`atomos_ingress_definition::protected::CARDS`]; none where `cards` is
/// not there, or no unit states a refusal of it.
///
/// # Errors
///
/// Why `cards`, or a statement beneath it, is not read.
pub(crate) fn refusal_in(cards: &Path, card: u32) -> Result<Option<String>, String> {
    let unread =
        |path: &Path, error: &dyn std::error::Error| format!("{}: {}", path.display(), said(error));
    let entries = match std::fs::read_dir(cards) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unread(cards, &error)),
    };
    for entry in entries {
        let entry = entry.map_err(|error| unread(cards, &error))?;
        let path = entry.path().join(REFUSED);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(unread(&path, &error)),
        };
        let (index, reason) = read_refusal(&text).map_err(|error| unread(&path, &error))?;
        if index == card {
            return Ok(Some(reason));
        }
    }
    Ok(None)
}

/// That the program on every interface the network of `interface` is
/// judged on -- its port, or each card of the bond its port is -- is the
/// image's, and the image's object the one whose digest its compiler record
/// holds: the program, its tag, the interfaces it runs on and the object's
/// digest, where it is.
///
/// # Errors
///
/// What runs there instead -- on a card whose unit's run the kernel
/// refused, with the kernel's reason ([`REFUSAL_NAMED`]) -- or why it was
/// not asked.
pub(crate) fn program_on(interface: &str, asked: &mut dyn Kernel) -> Result<String, String> {
    let unasked = |why: String| format!("not asked: {why}");
    let port = asked.port(interface).map_err(unasked)?;
    let mut seen = Vec::new();
    for (card, index) in asked.cards(&port).map_err(unasked)? {
        let shown = asked.shown(&card).map_err(unasked)?;
        let on = match (card == interface, card == port) {
            (true, _) => interface.to_owned(),
            (false, true) => format!("{interface}'s port {port}"),
            (false, false) => format!("{interface}'s card {card} of the bond {port}"),
        };
        let Some((name, tag)) = program_shown(&shown) else {
            let why = asked
                .refused(index)
                .map_err(unasked)?
                .map_or_default(|reason| format!(": {REFUSAL_NAMED}{reason}"));
            return Err(format!("no XDP program runs on {on}{why}"));
        };
        let built = format!("{:016x}", asked.tag().map_err(unasked)?);
        if name != atomos_ingress_definition::layout::PROGRAM || tag != built {
            return Err(format!(
                "{on} runs {name}, tag {tag}, where the image's program is {}, tag {built}",
                atomos_ingress_definition::layout::PROGRAM
            ));
        }
        seen.push(format!("{card} runs {name} tag {tag}"));
    }
    // A port with no card to ask was seen to run nothing.
    if seen.is_empty() {
        return Err(unasked(format!("{port} has no card to ask")));
    }
    let digest = asked.digest().map_err(unasked)?;
    if digest == COMPILER.object_sha256 {
        Ok(format!(
            "{}; its object's SHA-256 {digest}",
            seen.join(", ")
        ))
    } else {
        Err(format!(
            "the image's object {OBJECT} has the digest {digest}, where its compiler record \
             holds {}",
            COMPILER.object_sha256
        ))
    }
}

/// The XDP program `ip -details link show` names on an interface, by its
/// name and its tag: the words after `name` and `tag` on its line, the line
/// that begins `prog/xdp`.
fn program_shown(shown: &str) -> Option<(String, String)> {
    let line = shown
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with("prog/xdp"))?;
    let words: Vec<&str> = line.split_whitespace().collect();
    let after = |key: &str| -> Option<String> {
        let at = words.iter().position(|word| *word == key)?;
        words.get(at + 1).map(|word| (*word).to_owned())
    };
    Some((after("name")?, after("tag")?))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use atomos_ingress::xdp::loader::source;
    use atomos_ingress_definition::budgets::Class;
    use atomos_ingress_definition::layout::COMPILER;
    use atomos_ingress_definition::protected::{REFUSED, refusal};
    use atomos_monotonic::Moved;

    use super::{
        CLIENT, DROP, FLOODED, HOST, Kernel, MEASURED, PASS, PORT_NETWORK, Ran, about, about_with,
        hardware_of, hex, most_records, passing, program_shown, refusal_in, scenarios,
    };
    use crate::answer::Answer;
    use crate::ingress::borrowed::tests::{counted, offsets};
    use crate::ingress::borrowed::{Borrowing, limit};
    use crate::ingress::stopped::{STOPPED, Stopped};

    /// The run of the flood, the last scenario, and of the measured frames
    /// after it.
    const FLOOD_RUN: usize = 10;
    const MEASURED_RUN: usize = 11;
    /// And of the first borrowing after them.
    const BORROWED_RUN: usize = 12;

    /// A stand-in for the kernel: what it shows, the tag and digest it
    /// gives, what each run comes to -- each run's frames counted, and
    /// whether its port carried a network untagged -- and what the stopped
    /// runs come to, and the frame they were handed.
    struct Stand {
        port: Result<String, String>,
        cards: Option<Result<Vec<(String, u32)>, String>>,
        tried: Result<Vec<BTreeSet<[u8; 12]>>, String>,
        shown: Result<String, String>,
        tag: Result<u64, String>,
        digest: Result<String, String>,
        runs: Vec<Result<Ran, String>>,
        asked: Vec<usize>,
        untagged: Vec<bool>,
        looked_at: Vec<String>,
        stopped: Result<Stopped, String>,
        stopped_frames: Vec<Vec<u8>>,
        refusal: Result<Option<String>, String>,
    }

    impl Kernel for Stand {
        fn tag(&mut self) -> Result<u64, String> {
            self.tag.clone()
        }

        fn digest(&mut self) -> Result<String, String> {
            self.digest.clone()
        }

        fn port(&mut self, _: &str) -> Result<String, String> {
            self.port.clone()
        }

        fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
            self.cards
                .clone()
                .unwrap_or_else(|| Ok(vec![(port.to_owned(), 3)]))
        }

        fn tried(&mut self, frame: &[u8], at: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            self.looked_at.push(format!("{at}: {} bytes", frame.len()));
            self.tried.clone()
        }

        fn shown(&mut self, interface: &str) -> Result<String, String> {
            self.looked_at.push(interface.to_owned());
            self.shown.clone()
        }

        fn refused(&mut self, _: u32) -> Result<Option<String>, String> {
            self.refusal.clone()
        }

        fn verdicts(
            &mut self,
            _: &[[u8; 6]],
            untagged: bool,
            frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<Ran, String> {
            self.asked.push(frames.count());
            self.untagged.push(untagged);
            self.runs.remove(0)
        }

        fn stopped(&mut self, frame: &[u8]) -> Result<Stopped, String> {
            self.stopped_frames.push(frame.to_vec());
            self.stopped.clone()
        }
    }

    /// Stopped runs as the kernel makes them: a run of many a stop fell
    /// into cut short once and made again to its verdict, and 900 runs of
    /// one never, 61 stops of 64 into one.
    fn stopped_right() -> Stopped {
        Stopped {
            rounds: 1,
            many: (PASS, 1),
            ones: 900,
            ones_interrupted: 0,
            ones_verdicts: BTreeSet::from([PASS]),
            stops: (61, 64),
        }
    }

    /// What [`stopped_right`] says.
    const STOPPED_SAID: &str = "stopped and continued, a run of 1000000 a stop fell into in round \
                                1 was cut short once and made again to its verdict, and 900 runs \
                                of one none of the 61 times a stop fell into one, of 64 stops";

    /// Every class's records, the `kept` among them.
    fn records(kept: &[(Class, [u8; 6])]) -> Vec<BTreeSet<[u8; 12]>> {
        Class::ALL
            .into_iter()
            .map(|class| {
                kept.iter()
                    .filter(|(each, _)| *each == class)
                    .map(|(_, hardware)| source(PORT_NETWORK, *hardware))
                    .collect()
            })
            .collect()
    }

    /// What the program comes to on every scenario, as the kernel runs
    /// it, then on the measured frames, then on each borrowing, paced by a
    /// clock that moves by its pauses alone.
    fn right() -> Vec<Result<Ran, String>> {
        scenarios()
            .into_iter()
            .map(|scenario| {
                Ok(Ran {
                    verdicts: scenario
                        .frames
                        .map(|(_, verdict)| (verdict.unwrap_or(PASS), Duration::from_nanos(1)))
                        .collect(),
                    records: records(&scenario.kept),
                    took: Duration::from_millis(1_500),
                    interruptions: 0,
                })
            })
            .chain([Ok(Ran {
                verdicts: vec![
                    (PASS, Duration::from_nanos(38)),
                    (DROP, Duration::from_nanos(21)),
                ],
                ..Ran::default()
            })])
            .chain(Borrowing::BOTH.map(|borrowing| {
                Ok(Ran {
                    verdicts: counted(limit(borrowing.budget()), &offsets(borrowing))
                        .into_iter()
                        .map(|verdict| (verdict, Duration::ZERO))
                        .collect(),
                    ..Ran::default()
                })
            }))
            .collect()
    }

    /// What the borrowings come to as [`right`] has the kernel give them.
    const BORROWED_SAID: &str = "a newcomer whose address a flood borrowed was let through \
                                 again 2000 ms after it and a second time 4000 ms after, the \
                                 budget's interval 2000 ms; a client with a lease whose address \
                                 and hardware a flood borrowed was let through again 1000 ms \
                                 after it and a second time 2000 ms after, the budget's \
                                 interval 1000 ms";

    fn stand(runs: Vec<Result<Ran, String>>) -> Stand {
        Stand {
            port: Ok("lan".to_owned()),
            cards: None,
            tried: Ok(Vec::new()),
            shown: Ok(String::new()),
            tag: Ok(0x3b18_5187_f185_5c4c),
            digest: Ok(COMPILER.object_sha256.to_owned()),
            runs,
            asked: Vec::new(),
            untagged: Vec::new(),
            looked_at: Vec::new(),
            stopped: Ok(stopped_right()),
            stopped_frames: Vec::new(),
            refusal: Ok(None),
        }
    }

    /// What `ip -details link show` says of an interface the program runs
    /// on.
    const SHOWN: &str = "3: lan: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 xdp qdisc fq_codel \
                         state UP mode DEFAULT group default qlen 1000\n    link/ether \
                         52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff promiscuity 0\n    prog/xdp \
                         id 42 name atomos_ingress tag 3b185187f1855c4c jited \n";

    #[test]
    fn the_verdicts_hold_where_each_is_the_program_s_and_say_what_a_frame_costs() {
        let mut kernel = stand(right());
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut kernel, &Moved::new()),
            Some(Answer::Measured(format!(
                "a frame passed costs 38 ns, a frame dropped 21 ns; 600000 frames from made-up \
                 sources made 1 records of broadcasters and 0 of newcomers in 1500 ms; \
                 {BORROWED_SAID}; {STOPPED_SAID}"
            )))
        );
        let flood = 2 + 2 * usize::try_from(FLOODED).expect("a count");
        // Each borrowing's flood and its owner's asking after it.
        assert_eq!(
            kernel.asked,
            [
                17,
                6,
                5,
                40,
                25,
                26,
                11,
                21,
                40,
                32,
                flood,
                2,
                5 + 45,
                6 + 25
            ]
        );
        // Every run on a port that carries its network untagged as well,
        // but the one of a port that carries the VLAN alone.
        let vlan_alone: Vec<usize> = kernel
            .untagged
            .iter()
            .enumerate()
            .filter(|(_, untagged)| !**untagged)
            .map(|(run, _)| run)
            .collect();
        assert_eq!(vlan_alone, [9]);
        assert_eq!(kernel.untagged.len(), kernel.asked.len());
        assert_eq!(MEASURED, 100_000);
        // The stopped runs are handed the frame measured to pass.
        assert_eq!(kernel.stopped_frames, [passing()]);
        assert_eq!(STOPPED, 1_000_000);
    }

    #[test]
    fn stopped_runs_the_kernel_did_not_make_as_relied_on_fail_the_verdicts() {
        let mut kernel = stand(right());
        kernel.stopped = Err("the kernel refused to run the program".to_owned());
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "not stopped: the kernel refused to run the program".to_owned()
            ))
        );
        let mut kernel = stand(right());
        kernel.stopped = Ok(Stopped {
            ones_interrupted: 1,
            ..stopped_right()
        });
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "the kernel cut 1 of 900 runs of one short, which it is to count done before \
                 it looks for a signal"
                    .to_owned()
            ))
        );
    }

    #[test]
    fn measured_runs_the_kernel_cut_short_hold_and_say_they_were_made_again() {
        for (interruptions, said) in [
            (1, "measured again once the kernel cut its run short"),
            (
                3,
                "measured again each of the 3 times the kernel cut a run short",
            ),
        ] {
            let mut runs = right();
            if let Ok(ran) = &mut runs[MEASURED_RUN] {
                ran.interruptions = interruptions;
            }
            assert_eq!(
                about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
                Some(Answer::Measured(format!(
                    "a frame passed costs 38 ns, a frame dropped 21 ns, {said}; 600000 frames \
                     from made-up sources made 1 records of broadcasters and 0 of newcomers in \
                     1500 ms; {BORROWED_SAID}; {STOPPED_SAID}"
                )))
            );
        }
    }

    #[test]
    fn the_sources_a_scenario_tells_apart_are_sources_of_their_own() {
        // `made_up` keeps the upper six bits of a mark alone: marks closer
        // than four would be one source, which the boot's first run of
        // `from_any_port` was, its three newcomers held to one budget.
        let sources = |frames: Vec<(Vec<u8>, u32)>| -> BTreeSet<Vec<u8>> {
            frames
                .iter()
                .map(|(frame, _)| frame[6..12].to_vec())
                .collect()
        };
        assert_eq!(sources(super::from_any_port()).len(), 4);
        let burst = super::newcomers_at_once();
        let twice = sources(super::tagged_twice(burst));
        // The client, the VLAN's newcomers -- `burst` of them, then three
        // beyond -- and the port's newcomer.
        assert_eq!(
            twice.len(),
            1 + usize::try_from(burst + 3).expect("a count") + 1
        );
    }

    #[test]
    fn a_verdict_the_program_does_not_give_fails_naming_the_frame() {
        let mut runs = right();
        if let Ok(ran) = &mut runs[1] {
            ran.verdicts[5].0 = PASS;
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "a client with a lease: frame 6 passed where dropped".to_owned()
            ))
        );
        let mut runs = right();
        if let Ok(ran) = &mut runs[0] {
            ran.verdicts[0].0 = 3;
            ran.verdicts[1].0 = 3;
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "the early drops: frame 1 given 3 where dropped, frame 2 given 3 where dropped"
                    .to_owned()
            ))
        );
        let mut runs = right();
        if let Ok(ran) = &mut runs[3] {
            ran.verdicts.truncate(1);
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "newcomers seen twice: the kernel gave 1 verdicts for 40 frames".to_owned()
            ))
        );
        // A frame tagged for a VLAN the port does not carry let through as
        // the port's own network's, or as no network's on a port that
        // carries the VLAN alone.
        for (run, said) in [
            (
                8,
                "a VLAN the port does not carry: frame 1 passed where dropped",
            ),
            (
                9,
                "a VLAN the port does not carry, on a port of no untagged network: frame 1 \
                 passed where dropped",
            ),
        ] {
            let mut runs = right();
            if let Ok(ran) = &mut runs[run] {
                ran.verdicts[0].0 = PASS;
            }
            assert_eq!(
                about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
                Some(Answer::Failed(said.to_owned()))
            );
        }
    }

    #[test]
    fn a_dhcp_message_or_an_announcement_tagged_for_a_vlan_its_port_does_not_carry_is_dropped() {
        // To a server or to a client, or an LLDP announcement, behind a
        // priority tag or with the VLAN's tag within, from any port, on a
        // port with its own network untagged and on one without, and behind
        // a service tag whatever its number -- while every other frame
        // tagged so is judged as an untagged one, a segment passing.
        // The first tag that names a VLAN -- uncarried where it is a
        // service tag, whatever its number -- and whether what lies behind
        // the tags is read by a packet socket of DHCP's or LLDP's.
        let read = |frame: &[u8]| -> (Option<bool>, bool) {
            let mut named = None;
            let mut at = 12;
            while let Some(tpid @ ([0x81, 0x00] | [0x88, 0xa8])) = frame.get(at..at + 2) {
                let vid = u16::from_be_bytes([frame[at + 2], frame[at + 3]]) & 0x0fff;
                if vid != 0 {
                    named = named.or(Some(
                        tpid == [0x88, 0xa8] || super::NOT_CARRIED.contains(&vid),
                    ));
                }
                at += 4;
            }
            let ip = &frame[at + 2..];
            let udp = &ip[usize::from(ip[0] & 0x0f) * 4..];
            let dhcp = frame[at..at + 2] == [0x08, 0x00]
                && ip[9] == 17
                && matches!(udp[2..4], [0, 67 | 68]);
            (named, dhcp || frame[at..at + 2] == [0x88, 0xcc])
        };
        for frames in [
            super::not_carried(),
            super::not_carried_beside_no_untagged(),
        ] {
            let tagged_so: Vec<(bool, u32)> = frames
                .iter()
                .filter_map(|(frame, verdict)| {
                    let (named, to_a_server) = read(frame);
                    named
                        .is_some_and(|uncarried| uncarried)
                        .then_some((to_a_server, *verdict))
                })
                .collect();
            let to_servers: Vec<u32> = tagged_so
                .iter()
                .filter(|(to_a_server, _)| *to_a_server)
                .map(|(_, verdict)| *verdict)
                .collect();
            assert!(to_servers.len() >= 17);
            assert!(to_servers.iter().all(|verdict| *verdict == DROP));
            let others: Vec<u32> = tagged_so
                .iter()
                .filter(|(to_a_server, _)| !*to_a_server)
                .map(|(_, verdict)| *verdict)
                .collect();
            assert!(others.len() >= 10);
            assert!(others.contains(&PASS));
        }
        assert_eq!(super::NOT_CARRIED, [99, 4094]);
        assert!(!super::NOT_CARRIED.contains(&super::VLAN));
    }

    #[test]
    fn a_record_lost_or_records_beyond_the_budgets_fail_the_flood() {
        let mut runs = right();
        if let Ok(ran) = &mut runs[FLOOD_RUN] {
            ran.records[Class::Broadcast.number() as usize].clear();
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(format!(
                "a flood of made-up sources: the record of the broadcast source {} is gone",
                hex(HOST)
            )))
        );
        let mut runs = right();
        if let Ok(ran) = &mut runs[FLOOD_RUN] {
            ran.records[Class::Newcomer.number() as usize] = (0..100_u32)
                .map(|index| source(PORT_NETWORK, super::made_up_by(0xd0, index)))
                .collect();
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "a flood of made-up sources: 100 records of dhcp-newcomer sources were made in \
                 1500 ms, where the budgets let 24 be made"
                    .to_owned()
            ))
        );
        assert_eq!(hex(CLIENT), "02:00:00:00:00:2a");
        assert_eq!(hardware_of(&hex(CLIENT)), Some(CLIENT));
        for unread in [
            "02:00:00:00:00",
            "02:00:00:00:00:2a:01",
            "02:00:00:00:00:2",
            "zz:00:00:00:00:2a",
            "",
        ] {
            assert_eq!(hardware_of(unread), None, "{unread:?}");
        }
        assert_eq!(
            most_records(Class::Broadcast, Duration::from_millis(500)),
            1_280
        );
    }

    #[test]
    fn verdicts_the_kernel_would_not_give_are_said_so() {
        assert_eq!(
            about_with(
                "xdp-verdicts",
                &[],
                &mut stand(vec![Err("refused".to_owned())]),
                &Moved::new()
            ),
            Some(Answer::Failed("not asked: refused".to_owned()))
        );
        let mut runs = right();
        runs[MEASURED_RUN] = Err("refused".to_owned());
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed("not measured: refused".to_owned()))
        );
        let mut runs = right();
        runs[MEASURED_RUN] = Ok(Ran {
            verdicts: vec![(PASS, Duration::ZERO)],
            ..Ran::default()
        });
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "the measured frames were given [(2, 0ns)]".to_owned()
            ))
        );
    }

    /// Verifies: REQ-FIREWALL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_whose_unit_s_run_the_kernel_refused_is_named_with_the_kernel_s_reason() {
        let mut kernel = stand(Vec::new());
        kernel.port = Ok("trunk".to_owned());
        kernel.cards = Some(Ok(vec![("eth1".to_owned(), 5), ("eth2".to_owned(), 6)]));
        kernel.refusal = Ok(Some("the kernel refused the program".to_owned()));
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "no XDP program runs on voice's card eth1 of the bond trunk: its unit's run was \
                 refused by the kernel: the kernel refused the program"
                    .to_owned()
            ))
        );
        kernel.refusal = Err("unstated".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: unstated".to_owned()))
        );
    }

    /// A directory of the cards' directories `held`, each by its socket's
    /// name and with the refusal it states, if any, as the cards' units
    /// keep them.
    fn cards(held: &[(&str, Option<&str>)]) -> tempfile::TempDir {
        let cards = tempfile::Builder::new()
            .prefix("atomos-testd-cards-")
            .tempdir()
            .expect("a directory of the test's own");
        for (socket, stated) in held {
            let card = cards.path().join(socket);
            std::fs::create_dir(&card).expect("a card's directory");
            if let Some(stated) = stated {
                std::fs::write(card.join(REFUSED), stated).expect("its refusal");
            }
        }
        cards
    }

    /// Verifies: REQ-FIREWALL-221. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_s_refusal_is_read_beside_a_card_that_states_none_in_either_order() {
        let stated = refusal(5, "Permission denied");
        for held in [
            [
                ("pci-0000:00:10.0", None),
                ("pci-0000:00:11.0", Some(stated.as_str())),
            ],
            [
                ("pci-0000:00:10.0", Some(stated.as_str())),
                ("pci-0000:00:11.0", None),
            ],
        ] {
            let cards = cards(&held);
            assert_eq!(
                refusal_in(cards.path(), 5),
                Ok(Some("Permission denied".to_owned())),
                "{held:?}"
            );
            // A card no unit states a refusal of, every directory looked
            // through.
            assert_eq!(refusal_in(cards.path(), 7), Ok(None), "{held:?}");
        }
    }

    /// Verifies: REQ-FIREWALL-221. Technique: partition. Oracle: specification.
    #[test]
    fn no_refusal_is_read_where_no_card_states_one_or_the_cards_directory_is_gone() {
        let cards = cards(&[("pci-0000:00:10.0", None)]);
        assert_eq!(refusal_in(cards.path(), 5), Ok(None));
        assert_eq!(refusal_in(&cards.path().join("gone"), 5), Ok(None));
    }

    /// Verifies: REQ-FIREWALL-221. Technique: fault-injection. Oracle:
    /// specification.
    #[test]
    fn a_cards_directory_or_a_refusal_that_cannot_be_read_says_which_and_why() {
        let plain = cards(&[("pci-0000:00:10.0", None)]);
        let file = plain.path().join("pci-0000:00:10.0").join("plain");
        std::fs::write(&file, "x").expect("a file");
        let why = refusal_in(&file, 5).expect_err("a file is no directory");
        assert!(
            why.starts_with(&format!("{}: ", file.display())) && why.ends_with("(os error 20)"),
            "{why}"
        );
        let held = cards(&[("pci-0000:00:10.0", None)]);
        let refused = held.path().join("pci-0000:00:10.0").join(REFUSED);
        std::fs::create_dir(&refused).expect("a directory where the refusal is");
        let why = refusal_in(held.path(), 5).expect_err("a directory is no refusal");
        assert!(
            why.starts_with(&format!("{}: ", refused.display())) && why.ends_with("(os error 21)"),
            "{why}"
        );
        let unreasoned = cards(&[("pci-0000:00:10.0", Some("5\n"))]);
        let why = refusal_in(unreasoned.path(), 5).expect_err("a refusal without its reason");
        let stated = unreasoned.path().join("pci-0000:00:10.0").join(REFUSED);
        assert!(why.starts_with(&format!("{}: ", stated.display())), "{why}");
    }

    #[test]
    fn a_borrowed_address_its_owner_is_not_let_through_again_as_its_budget_says_fails() {
        // The owner dropped one interval after the flood: frame 25 is its
        // twentieth asking.
        let mut runs = right();
        if let Ok(ran) = &mut runs[BORROWED_RUN] {
            ran.verdicts[24].0 = DROP;
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "a newcomer whose address a flood borrowed: frame 25 dropped 2000 ms after the \
                 first, where the budget lets it through"
                    .to_owned()
            ))
        );
        let mut runs = right();
        runs[BORROWED_RUN] = Err("refused".to_owned());
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs), &Moved::new()),
            Some(Answer::Failed(
                "a newcomer whose address a flood borrowed: not asked: refused".to_owned()
            ))
        );
    }

    #[test]
    fn the_program_on_an_interface_is_the_image_s_by_its_name_tag_and_digest() {
        let mut kernel = stand(Vec::new());
        kernel.shown = Ok(SHOWN.to_owned());
        // What it observed where it held: each interface it was asked on,
        // the program and the tag that runs there, and the object's digest.
        let held = |on: &[&str]| {
            let runs: Vec<String> = on
                .iter()
                .map(|card| format!("{card} runs atomos_ingress tag 3b185187f1855c4c"))
                .collect();
            Some(Answer::Ok(crate::answer::value(format!(
                "{}; its object's SHA-256 {}",
                runs.join(", "),
                COMPILER.object_sha256
            ))))
        };
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            held(&["lan"])
        );
        // A VLAN's interface: the program asked of on its port.
        kernel.port = Ok("trunk".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            held(&["trunk"])
        );
        assert_eq!(kernel.looked_at, ["lan", "trunk"]);
        kernel.port = Ok("lan".to_owned());
        kernel.digest = Ok("00".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(format!(
                "the image's object /usr/lib/atomos/xdp/ingress.o has the digest 00, where its \
                 compiler record holds {}",
                COMPILER.object_sha256
            )))
        );
        kernel.digest = Err("unreadable".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: unreadable".to_owned()))
        );
        kernel.tag = Ok(1);
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "lan runs atomos_ingress, tag 3b185187f1855c4c, where the image's program is \
                 atomos_ingress, tag 0000000000000001"
                    .to_owned()
            ))
        );
        kernel.tag = Err("no object".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: no object".to_owned()))
        );
        kernel.shown = Ok("3: lan: <UP> mtu 1500\n".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("no XDP program runs on lan".to_owned()))
        );
        kernel.port = Ok("trunk".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "no XDP program runs on voice's port trunk".to_owned()
            ))
        );
        kernel.port = Err("voice is not there".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: voice is not there".to_owned()))
        );
        // A network on a bond: on each of its cards, none on the bond.
        kernel.port = Ok("trunk".to_owned());
        kernel.cards = Some(Ok(vec![("eth1".to_owned(), 5), ("eth2".to_owned(), 6)]));
        kernel.tag = Ok(0x3b18_5187_f185_5c4c);
        kernel.digest = Ok(COMPILER.object_sha256.to_owned());
        kernel.shown = Ok(SHOWN.to_owned());
        kernel.looked_at.clear();
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            held(&["eth1", "eth2"])
        );
        assert_eq!(kernel.looked_at, ["eth1", "eth2"]);
        kernel.shown = Ok(String::new());
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "no XDP program runs on voice's card eth1 of the bond trunk".to_owned()
            ))
        );
        kernel.cards = Some(Err("no bond".to_owned()));
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: no bond".to_owned()))
        );
        kernel.cards = None;
        kernel.port = Ok("lan".to_owned());
        kernel.shown = Err("no such device".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel, &Moved::new()),
            Some(Answer::Failed("not asked: no such device".to_owned()))
        );
    }

    #[test]
    fn a_bond_with_no_card_to_ask_was_seen_to_run_nothing_and_is_no_pass() {
        // Technique: boundary value -- no card at all. Oracle: the claim's
        // meaning: the program on every card, which nothing was seen to
        // show where there is none.
        let mut kernel = stand(Vec::new());
        kernel.shown = Ok(SHOWN.to_owned());
        kernel.port = Ok("trunk".to_owned());
        kernel.cards = Some(Ok(Vec::new()));
        assert_eq!(
            about_with("xdp-attached", &["voice"], &mut kernel, &Moved::new()),
            Some(Answer::Failed(
                "not asked: trunk has no card to ask".to_owned()
            ))
        );
        assert!(kernel.looked_at.is_empty(), "{:?}", kernel.looked_at);
    }

    #[test]
    fn a_program_is_read_off_its_line_by_its_name_and_tag() {
        assert_eq!(
            program_shown(SHOWN),
            Some(("atomos_ingress".to_owned(), "3b185187f1855c4c".to_owned()))
        );
        assert_eq!(program_shown("    prog/xdpgeneric id 7 tag ab\n"), None);
        assert_eq!(program_shown("    prog/xdp id 7 name x\n"), None);
    }

    #[test]
    fn asked_where_the_image_s_object_is_not_the_verdicts_fail_and_say_so() {
        // This machine is no image: the kernel's verdicts are not asked of
        // an object that is not there.
        let Some(Answer::Failed(why)) = about("xdp-verdicts", &[]) else {
            panic!("a failure");
        };
        assert!(
            why.contains(atomos_ingress_definition::layout::OBJECT),
            "{why}"
        );
    }

    #[test]
    fn held_back_asked_of_no_interface_holds_nothing_back_and_says_how() {
        assert_eq!(
            super::held_back(&[]),
            Err("usage: held-back <interface> <holding> <releasing>".to_owned())
        );
        assert_eq!(super::HELD_BACK, "held-back");
    }

    #[test]
    fn card_returned_asked_of_no_card_takes_nothing_off_and_says_how() {
        assert_eq!(
            super::card_returned(&[]),
            Err("usage: card-returned <interface> <number> <vlan> <socket> <card>".to_owned())
        );
        assert_eq!(super::CARD_RETURNED, "card-returned");
    }

    #[test]
    fn a_kind_of_another_s_or_the_wrong_fields_is_not_the_ingress_program_s() {
        assert_eq!(about("file-equals", &["/etc/hostname", "gw"]), None);
        // Asked of no interface, nothing of the machine's is held back,
        // served, taken off its bus or looked through.
        for kind in [
            "dhcp-restarted",
            "xdp-served",
            "xdp-late-port",
            "xdp-vlan-remade",
            "xdp-judged",
            "xdp-uncarried",
        ] {
            assert_eq!(about(kind, &[]), None, "{kind}");
        }
        assert_eq!(about("bpf-unheld", &["lan"]), None);
        assert_eq!(
            about_with("xdp-attached", &[], &mut stand(Vec::new()), &Moved::new()),
            None
        );
        assert_eq!(
            about_with(
                "xdp-verdicts",
                &["lan"],
                &mut stand(Vec::new()),
                &Moved::new()
            ),
            None
        );
    }

    /// Requirement: testd's three commands of the ingress program are one
    /// arm of its command line, and a name that is none of them is said,
    /// never run. Technique: the one name outside the three. Oracle: the
    /// error's words.
    #[test]
    fn a_verb_that_is_no_command_of_the_ingress_program_is_said() {
        assert_eq!(
            super::verb("unheld", &[]),
            Err("unheld is no command of the ingress program's".to_owned())
        );
        // The breaker's two, called amiss, say how they are called.
        for (verb, said) in [
            (super::CARRY, "called as xdp-carry <interface> <vlan>"),
            (super::UNCARRY, "called as xdp-uncarry <interface> <vlan>"),
        ] {
            assert_eq!(super::verb(verb, &[]), Err(said.to_owned()));
        }
    }
}
