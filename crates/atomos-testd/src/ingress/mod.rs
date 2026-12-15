// SPDX-License-Identifier: Apache-2.0

//! The XDP ingress program asked of the kernel that runs it (decision
//! 0086): `xdp-verdicts`, `xdp-attached` and `xdp-reattached`
//! (docs/boot/testd.md).
//!
//! Each loads the image's object itself, a second instance with maps of its
//! own, through `atomos-node`'s own loader: the kernel's tag of what it
//! loads is the tag of the image's program, and its verdicts on frames the
//! daemon makes are the program's. `xdp-reattached` attaches its instance
//! to an interface it makes and a VLAN on it, by `atomos-node`'s own round,
//! asks the program's verdicts through each detach and reattach, and has
//! the kernel take the links off under it.
//!
//! - [`frames`]: the frames, and a server's answer known when one is seen.
//! - `kernel`: the kernel asked, the one file here that asks it.

pub(crate) mod frames;
mod kernel;

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_node::xdp::budgets::{self, Budget, Class, Scope};
use atomos_node::xdp::layout::{OBJECT, OBJECT_SHA256};
use atomos_node::xdp::loader::source;

use crate::answer::Answer;
use frames::{
    ACK, FIN, SYN, arp_request, claiming, discovery, from_port, hardware_length, headed, made_up,
    segment, sent_from, tagged, unicast_discovery,
};

/// The kernel's verdict that drops a frame (`XDP_DROP`).
pub(crate) const DROP: u32 = 1;
/// And the one that lets it through (`XDP_PASS`).
pub(crate) const PASS: u32 = 2;

/// How often a frame is run to measure what it costs.
pub(crate) const MEASURED: u32 = 100_000;

/// The interface a frame is run as arriving on: the loopback's.
pub(crate) const LOOPBACK: u32 = 1;

/// A VLAN of the instance's on the loopback, by its number, and the index
/// its frames are judged under: an interface the program is attached to as
/// well, which stands aside for what reaches it untagged.
pub(crate) const VLAN: (u16, u32) = (30, 2);

/// What a run of frames came to on an instance of its own: each frame's
/// verdict and the mean time of its runs, the records the program holds of
/// each class's sources after, by their keys, and how long the run took.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Ran {
    /// Each frame's verdict, and what a run of it cost.
    pub(crate) verdicts: Vec<(u32, Duration)>,
    /// The records of each class, in [`Class::ALL`]'s order.
    pub(crate) records: Vec<BTreeSet<[u8; 12]>>,
    /// How long the run took.
    pub(crate) took: Duration,
}

/// The interface `xdp-reattached` makes, and the other end of its veth:
/// names no network of a machine's has, within the kernel's 15 bytes.
pub(crate) const PROBE: (&str, &str) = ("atomos-probe", "atomos-probe-p");

/// The VLAN `xdp-reattached` makes on [`PROBE`]: its interface's name and
/// its number.
pub(crate) const PROBE_VLAN: (&str, u16) = ("atomos-probe-v", 30);

/// Each step of `xdp-reattached` at which the program is asked its
/// verdicts, and the verdicts it is to give [`martians`]: the frame tagged
/// for [`PROBE_VLAN`] on [`PROBE`], then the frame untagged on the VLAN's
/// interface. Each step leaves the program's tables as a round leaves them
/// between two of its writes, so a step where a frame passes unjudged is a
/// window a frame of the wire passes by. Where the program is on both, the
/// port judges the tagged frame and the VLAN's interface stands aside for
/// the untagged one, which the port judged; where it left the VLAN's
/// interface, the port judges the tagged frame as its own; where it left
/// the port, the VLAN's interface judges for itself.
pub(crate) const STEPS: [(&str, [u32; 2]); 6] = [
    ("the first round", [DROP, PASS]),
    ("the VLAN's interface detached", [DROP, PASS]),
    (
        "the round that attached the VLAN's interface again",
        [DROP, PASS],
    ),
    ("the port detached", [PASS, DROP]),
    ("the round that attached the port again", [DROP, PASS]),
    ("both made again and a round", [DROP, PASS]),
];

/// The frames `xdp-reattached` asks the program's verdicts on at each of
/// [`STEPS`]: a martian -- a frame the program drops wherever it judges it
/// -- tagged for [`PROBE_VLAN`], as arriving on [`PROBE`], and the same
/// untagged, as arriving on the VLAN's interface, its tag stripped.
pub(crate) fn martians() -> [Vec<u8>; 2] {
    let martian = segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN);
    [tagged(&martian, PROBE_VLAN.1), martian]
}

/// What `xdp-reattached` saw of [`PROBE`]: what `ip -details link show`
/// said of it once `atomos-node`'s round attached the program, once it was
/// made again at its index, and once the next round ran -- the program's
/// verdicts on [`martians`] at each of [`STEPS`] -- and what the rounds
/// said.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Reattached {
    /// After the first round.
    pub(crate) attached: String,
    /// After the interface was made again, which took the link off.
    pub(crate) taken: String,
    /// After the next round.
    pub(crate) again: String,
    /// The verdicts at each step.
    pub(crate) verdicts: Vec<[u32; 2]>,
    /// What the rounds said, as the journal would be told.
    pub(crate) said: String,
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

    /// What `ip -details link show dev <interface>` says.
    ///
    /// # Errors
    ///
    /// Why it says nothing.
    fn shown(&mut self, interface: &str) -> Result<String, String>;

    /// Each frame run as often as it says, in order, as arriving on the
    /// interface of the index `on`, on an instance of the image's program of
    /// its own, loaded afresh, every protection set for the loopback and for
    /// its [`VLAN`], and `known` holding a lease on both.
    ///
    /// # Errors
    ///
    /// Why the kernel did not run it.
    fn verdicts(
        &mut self,
        known: &[[u8; 6]],
        on: u32,
        frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
    ) -> Result<Ran, String>;

    /// The image's program, loaded afresh, attached to [`PROBE`] and to
    /// [`PROBE_VLAN`] on it by a round of `atomos-node`'s own; the VLAN's
    /// interface detached by `atomos-node`'s own loader, and a round; the
    /// port detached, and a round; both interfaces then gone and made
    /// again at the same indices, which takes the links off and leaves the
    /// round's books as they were; and a round run again: what was seen,
    /// with the verdicts on [`martians`] at each of [`STEPS`].
    ///
    /// # Errors
    ///
    /// Why it was not seen.
    fn reattached(&mut self) -> Result<Reattached, String>;
}

/// The claims about the ingress program, answered: none where `kind` is
/// none of them.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    if !matches!(kind, "xdp-verdicts" | "xdp-attached" | "xdp-reattached") {
        return None;
    }
    about_with(kind, fields, &mut kernel::Machine)
}

/// [`about`], asking `asked`.
fn about_with(kind: &str, fields: &[&str], asked: &mut dyn Kernel) -> Option<Answer> {
    Some(match (kind, fields) {
        ("xdp-verdicts", []) => verdicts(asked),
        ("xdp-attached", [interface]) => attached(interface, asked),
        ("xdp-reattached", []) => reattached(asked),
        _ => return None,
    })
}

/// A run of frames on an instance of its own, the clients that hold a
/// lease there, the interface the frames arrive on, the verdict each frame
/// is to get -- none where any will do -- and the sources whose records on
/// the loopback it is to keep.
struct Scenario {
    /// What it shows, for a failure to say.
    name: &'static str,
    /// The clients that hold a lease.
    known: Vec<[u8; 6]>,
    /// The index of the interface the frames arrive on.
    on: u32,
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
        (headed(&segment(CLIENT, (SENDER, OWN), SYN), 0x65), DROP),
        (headed(&discovery(CLIENT, 3), 0x44), DROP),
    ]
}

/// What the program is asked: the ruleset's early drops and what is not
/// one, a client with a lease beyond its budget, newcomers beyond theirs
/// and never made known by being seen again, a VLAN's frames judged on its
/// port -- behind a tag within its tag as well, and on the VLAN's own
/// interface where they reach it still tagged -- a client's source borrowed
/// to ask for others, messages to a server from any port, and a flood of
/// made-up sources that keeps every record there was.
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
            known: Vec::new(),
            on: LOOPBACK,
            frames: each(early()),
            kept: Vec::new(),
        },
        Scenario {
            name: "a client with a lease",
            known: vec![CLIENT],
            on: LOOPBACK,
            frames: each(client),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a newcomer's own budget",
            known: Vec::new(),
            on: LOOPBACK,
            frames: each(one_newcomer),
            kept: vec![(Class::Newcomer, made_up_by(0x0a, 0))],
        },
        Scenario {
            name: "newcomers seen twice",
            known: Vec::new(),
            on: LOOPBACK,
            frames: each(twice),
            kept: Vec::new(),
        },
        Scenario {
            name: "a VLAN judged on its port",
            known: vec![CLIENT],
            on: LOOPBACK,
            frames: each(on_the_vlan(burst)),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a tag within a VLAN's tag",
            known: vec![CLIENT],
            on: LOOPBACK,
            frames: each(tagged_twice(burst)),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a tagged frame on a VLAN's own interface",
            known: Vec::new(),
            on: VLAN.1,
            frames: each(on_the_vlan_s_interface(burst)),
            kept: Vec::new(),
        },
        Scenario {
            name: "a client's source borrowed",
            known: vec![CLIENT],
            on: LOOPBACK,
            frames: each(borrowed()),
            kept: vec![(Class::Newcomer, CLIENT), (Class::Dhcp, CLIENT)],
        },
        Scenario {
            name: "a server's port asked from any other",
            known: vec![CLIENT],
            on: LOOPBACK,
            frames: each(from_any_port()),
            kept: vec![(Class::Dhcp, CLIENT)],
        },
        flood(),
    ]
}

/// A VLAN's frames, judged on its port by the VLAN's budgets: a client's
/// five at once and not a sixth, a port's `burst` of newcomers at once and
/// not one more -- and the port's own budgets untouched by them.
fn on_the_vlan(burst: u32) -> Vec<(Vec<u8>, u32)> {
    let vlan = VLAN.0;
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
    let vlan = VLAN.0;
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
        (twice(&newcomer(0x32, 0), 99, vlan), PASS),
        (twice(&newcomer(0x32, 1), vlan, 0), PASS),
    ];
    let rest = (2..burst).map(move |index| (twice(&newcomer(0x32, index), 0, vlan), PASS));
    let beyond = [
        (twice(&newcomer(0x38, 0), 0, vlan), DROP),
        (twice(&newcomer(0x38, 1), 99, vlan), DROP),
        (twice(&newcomer(0x38, 2), vlan, 0), DROP),
        (twice(&discovery(CLIENT, 2), 0, vlan), PASS),
        (newcomer(0x34, 0), PASS),
    ];
    first.into_iter().chain(rest).chain(beyond).collect()
}

/// Frames as the [`VLAN`]'s own interface sees them: untagged, its port's
/// to judge, all let pass however many; still tagged, judged there -- a
/// port's newcomers at once and not one more.
fn on_the_vlan_s_interface(burst: u32) -> Vec<(Vec<u8>, u32)> {
    let newcomer = |mark: u8, index: u32| discovery(made_up_by(mark, index), index);
    (0..burst + 4)
        .map(|index| (newcomer(0x40, index), PASS))
        .chain((0..=burst).map(|index| {
            (
                tagged(&newcomer(0x44, index), 0),
                if index < burst { PASS } else { DROP },
            )
        }))
        .collect()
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
        known: vec![CLIENT],
        on: LOOPBACK,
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
        (segment(CLIENT, (SENDER, OWN), ACK), MEASURED),
        (segment(CLIENT, (Ipv4Addr::LOCALHOST, OWN), SYN), MEASURED),
    ]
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
        if !records(*class).is_some_and(|records| records.contains(&source(LOOPBACK, *hardware))) {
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
    let bytes: Vec<String> = hardware.iter().map(|byte| hex::encode([*byte])).collect();
    bytes.join(":")
}

/// `xdp-verdicts`: every scenario's verdicts and records the program's,
/// and what the flood made and what a frame costs said beside.
fn verdicts(asked: &mut dyn Kernel) -> Answer {
    let mut flooded = String::new();
    for scenario in scenarios() {
        let mut wanted = Vec::new();
        let mut frames = scenario.frames.map(|(frame, verdict)| {
            wanted.push(verdict);
            (frame, 1)
        });
        let ran = match asked.verdicts(&scenario.known, scenario.on, &mut frames) {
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
    let mut measured = measured().into_iter();
    match asked.verdicts(&[], LOOPBACK, &mut measured) {
        Ok(ran) => match ran.verdicts[..] {
            [(PASS, passed), (DROP, dropped)] => Answer::Measured(format!(
                "a frame passed costs {} ns, a frame dropped {} ns; {flooded}",
                passed.as_nanos(),
                dropped.as_nanos()
            )),
            _ => Answer::Failed(format!("the measured frames were given {:?}", ran.verdicts)),
        },
        Err(why) => Answer::Failed(format!("not measured: {why}")),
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

/// `xdp-attached`: the program on `interface` is the image's, and the
/// image's object the one its sources pin.
fn attached(interface: &str, asked: &mut dyn Kernel) -> Answer {
    let shown = match asked.shown(interface) {
        Ok(shown) => shown,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    let Some((name, tag)) = program_shown(&shown) else {
        return Answer::Failed(format!("no XDP program runs on {interface}"));
    };
    let built = match asked.tag() {
        Ok(tag) => format!("{tag:016x}"),
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    if name != atomos_node::xdp::layout::PROGRAM || tag != built {
        return Answer::Failed(format!(
            "{interface} runs {name}, tag {tag}, where the image's program is {}, tag {built}",
            atomos_node::xdp::layout::PROGRAM
        ));
    }
    match asked.digest() {
        Ok(digest) if digest == OBJECT_SHA256 => Answer::Ok,
        Ok(digest) => Answer::Failed(format!(
            "the image's object {OBJECT} has the digest {digest}, where its sources pin \
             {OBJECT_SHA256}"
        )),
        Err(why) => Answer::Failed(format!("not asked: {why}")),
    }
}

/// `xdp-reattached`: `atomos-node`'s round attached the program to
/// [`PROBE`], the kernel took the link off -- nothing ran there once the
/// interface was made again -- and the next round, its books unchanged,
/// attached it again and said the kernel had taken it off; and at each of
/// [`STEPS`], the program judged every frame that reached an interface it
/// was on.
fn reattached(asked: &mut dyn Kernel) -> Answer {
    let (probe, _) = PROBE;
    let (vlan, vid) = PROBE_VLAN;
    let seen = match asked.reattached() {
        Ok(seen) => seen,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    if seen.verdicts.len() != STEPS.len() {
        return Answer::Failed(format!(
            "the program was asked its verdicts at {} steps of {}",
            seen.verdicts.len(),
            STEPS.len()
        ));
    }
    let frames = [
        format!("a martian tagged for VLAN {vid} on {probe}"),
        format!("a martian untagged on {vlan}"),
    ];
    for ((step, wanted), given) in STEPS.iter().zip(&seen.verdicts) {
        for ((frame, wanted), given) in frames.iter().zip(wanted).zip(given) {
            if wanted != given {
                return Answer::Failed(format!(
                    "after {step}, {frame} was {}, not {}; the rounds said: {}",
                    word(*given),
                    word(*wanted),
                    seen.said.trim()
                ));
            }
        }
    }
    let ours = |shown: &str| {
        program_shown(shown).is_some_and(|(name, _)| name == atomos_node::xdp::layout::PROGRAM)
    };
    if !ours(&seen.attached) {
        return Answer::Failed(format!(
            "atomos-node's round did not attach the program to {probe}: {}; it said: {}",
            seen.attached.trim(),
            seen.said.trim()
        ));
    }
    if program_shown(&seen.taken).is_some() {
        return Answer::Failed(format!(
            "{probe}, made again, still runs an XDP program, so no link was taken off: {}",
            seen.taken.trim()
        ));
    }
    if !ours(&seen.again) {
        return Answer::Failed(format!(
            "the kernel took the link off {probe}, and atomos-node's next round did not attach \
             the program again: {}; it said: {}",
            seen.again.trim(),
            seen.said.trim()
        ));
    }
    if let Some(unsaid) = [probe, vlan].into_iter().find(|interface| {
        !seen
            .said
            .contains(&atomos_node::program::taken_off(interface))
    }) {
        return Answer::Failed(format!(
            "the program runs on {probe} again, but the round did not say the kernel had taken \
             it off {unsaid}; it said: {}",
            seen.said.trim()
        ));
    }
    Answer::Ok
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

    use atomos_node::xdp::budgets::Class;
    use atomos_node::xdp::layout::OBJECT_SHA256;
    use atomos_node::xdp::loader::source;

    use super::{
        CLIENT, DROP, FLOODED, HOST, Kernel, LOOPBACK, MEASURED, PASS, Ran, Reattached, STEPS,
        VLAN, about, about_with, hex, martians, most_records, program_shown, scenarios,
    };
    use crate::answer::Answer;

    /// The run of the flood, the last scenario, and of the measured frames
    /// after it.
    const FLOOD_RUN: usize = 9;
    const MEASURED_RUN: usize = 10;

    /// A stand-in for the kernel: what it shows, the tag and digest it
    /// gives, and what each run comes to -- each run's frames counted.
    struct Stand {
        shown: Result<String, String>,
        tag: Result<u64, String>,
        digest: Result<String, String>,
        runs: Vec<Result<Ran, String>>,
        asked: Vec<(usize, u32)>,
        reattached: Result<Reattached, String>,
    }

    impl Kernel for Stand {
        fn tag(&mut self) -> Result<u64, String> {
            self.tag.clone()
        }

        fn digest(&mut self) -> Result<String, String> {
            self.digest.clone()
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
            self.shown.clone()
        }

        fn verdicts(
            &mut self,
            _: &[[u8; 6]],
            on: u32,
            frames: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<Ran, String> {
            self.asked.push((frames.count(), on));
            self.runs.remove(0)
        }

        fn reattached(&mut self) -> Result<Reattached, String> {
            self.reattached.clone()
        }
    }

    /// Every class's records, the `kept` among them.
    fn records(kept: &[(Class, [u8; 6])]) -> Vec<BTreeSet<[u8; 12]>> {
        Class::ALL
            .into_iter()
            .map(|class| {
                kept.iter()
                    .filter(|(each, _)| *each == class)
                    .map(|(_, hardware)| source(LOOPBACK, *hardware))
                    .collect()
            })
            .collect()
    }

    /// What the program comes to on every scenario, as the kernel runs
    /// it, then on the measured frames.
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
                })
            })
            .chain([Ok(Ran {
                verdicts: vec![
                    (PASS, Duration::from_nanos(38)),
                    (DROP, Duration::from_nanos(21)),
                ],
                ..Ran::default()
            })])
            .collect()
    }

    fn stand(runs: Vec<Result<Ran, String>>) -> Stand {
        Stand {
            shown: Ok(String::new()),
            tag: Ok(0x3b18_5187_f185_5c4c),
            digest: Ok(OBJECT_SHA256.to_owned()),
            runs,
            asked: Vec::new(),
            reattached: Err("not asked".to_owned()),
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
            about_with("xdp-verdicts", &[], &mut kernel),
            Some(Answer::Measured(
                "a frame passed costs 38 ns, a frame dropped 21 ns; 600000 frames from made-up \
                 sources made 1 records of broadcasters and 0 of newcomers in 1500 ms"
                    .to_owned()
            ))
        );
        let flood = 2 + 2 * usize::try_from(FLOODED).expect("a count");
        let port = VLAN.1;
        assert_eq!(
            kernel.asked,
            [
                (17, LOOPBACK),
                (6, LOOPBACK),
                (5, LOOPBACK),
                (40, LOOPBACK),
                (25, LOOPBACK),
                (26, LOOPBACK),
                (37, port),
                (11, LOOPBACK),
                (21, LOOPBACK),
                (flood, LOOPBACK),
                (2, LOOPBACK)
            ]
        );
        assert_eq!(MEASURED, 100_000);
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
        let interface = sources(super::on_the_vlan_s_interface(burst));
        assert_eq!(
            interface.len(),
            usize::try_from(2 * burst + 5).expect("a count")
        );
    }

    #[test]
    fn a_verdict_the_program_does_not_give_fails_naming_the_frame() {
        let mut runs = right();
        if let Ok(ran) = &mut runs[1] {
            ran.verdicts[5].0 = PASS;
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs)),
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
            about_with("xdp-verdicts", &[], &mut stand(runs)),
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
            about_with("xdp-verdicts", &[], &mut stand(runs)),
            Some(Answer::Failed(
                "newcomers seen twice: the kernel gave 1 verdicts for 40 frames".to_owned()
            ))
        );
    }

    #[test]
    fn a_record_lost_or_records_beyond_the_budgets_fail_the_flood() {
        let mut runs = right();
        if let Ok(ran) = &mut runs[FLOOD_RUN] {
            ran.records[Class::Broadcast.number() as usize].clear();
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs)),
            Some(Answer::Failed(format!(
                "a flood of made-up sources: the record of the broadcast source {} is gone",
                hex(HOST)
            )))
        );
        let mut runs = right();
        if let Ok(ran) = &mut runs[FLOOD_RUN] {
            ran.records[Class::Newcomer.number() as usize] = (0..100_u32)
                .map(|index| source(LOOPBACK, super::made_up_by(0xd0, index)))
                .collect();
        }
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs)),
            Some(Answer::Failed(
                "a flood of made-up sources: 100 records of dhcp-newcomer sources were made in \
                 1500 ms, where the budgets let 24 be made"
                    .to_owned()
            ))
        );
        assert_eq!(hex(CLIENT), "02:00:00:00:00:2a");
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
                &mut stand(vec![Err("refused".to_owned())])
            ),
            Some(Answer::Failed("not asked: refused".to_owned()))
        );
        let mut runs = right();
        runs[MEASURED_RUN] = Err("refused".to_owned());
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs)),
            Some(Answer::Failed("not measured: refused".to_owned()))
        );
        let mut runs = right();
        runs[MEASURED_RUN] = Ok(Ran {
            verdicts: vec![(PASS, Duration::ZERO)],
            ..Ran::default()
        });
        assert_eq!(
            about_with("xdp-verdicts", &[], &mut stand(runs)),
            Some(Answer::Failed(
                "the measured frames were given [(2, 0ns)]".to_owned()
            ))
        );
    }

    #[test]
    fn the_program_on_an_interface_is_the_image_s_by_its_name_tag_and_digest() {
        let mut kernel = stand(Vec::new());
        kernel.shown = Ok(SHOWN.to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Ok)
        );
        kernel.digest = Ok("00".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed(format!(
                "the image's object /usr/lib/atomos/xdp/ingress.o has the digest 00, where its \
                 sources pin {OBJECT_SHA256}"
            )))
        );
        kernel.digest = Err("unreadable".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed("not asked: unreadable".to_owned()))
        );
        kernel.tag = Ok(1);
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed(
                "lan runs atomos_ingress, tag 3b185187f1855c4c, where the image's program is \
                 atomos_ingress, tag 0000000000000001"
                    .to_owned()
            ))
        );
        kernel.tag = Err("no object".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed("not asked: no object".to_owned()))
        );
        kernel.shown = Ok("3: lan: <UP> mtu 1500\n".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed("no XDP program runs on lan".to_owned()))
        );
        kernel.shown = Err("no such device".to_owned());
        assert_eq!(
            about_with("xdp-attached", &["lan"], &mut kernel),
            Some(Answer::Failed("not asked: no such device".to_owned()))
        );
    }

    /// What `ip -details link show` says of the probe with nothing on it.
    const BARE: &str = "9: atomos-probe@atomos-probe-p: <BROADCAST,MULTICAST,M-DOWN> mtu 1500 \
                        qdisc noop state DOWN\n    link/ether 6a:1e:2b:3c:4d:5e brd \
                        ff:ff:ff:ff:ff:ff promiscuity 0\n";

    /// What a round said of the probe and its VLAN, the kernel having taken
    /// their links.
    fn said_taken_off() -> String {
        format!(
            "<5>atomos-node: the ingress program is attached to atomos-probe=early (native)\n\
             <4>atomos-node: {}\n<4>atomos-node: {}\n",
            atomos_node::program::taken_off("atomos-probe"),
            atomos_node::program::taken_off("atomos-probe-v")
        )
    }

    #[test]
    fn the_frames_asked_through_a_detach_are_a_martian_tagged_and_untagged() {
        let [tagged, untagged] = martians();
        // The tag for VLAN 30 after the addresses, and the same frame
        // behind it.
        assert_eq!(tagged[12..16], [0x81, 0x00, 0x00, 30]);
        assert_eq!(tagged[..12], untagged[..12]);
        assert_eq!(tagged[16..], untagged[12..]);
        // From 127.0.0.1.
        assert_eq!(untagged[14 + 12..14 + 16], [127, 0, 0, 1]);
    }

    #[test]
    fn a_frame_passed_unjudged_at_a_step_of_a_detach_fails_naming_the_step() {
        let right: Vec<[u32; 2]> = STEPS.iter().map(|(_, verdicts)| *verdicts).collect();
        let seen = Reattached {
            attached: SHOWN.to_owned(),
            taken: BARE.to_owned(),
            again: SHOWN.to_owned(),
            verdicts: right.clone(),
            said: said_taken_off(),
        };
        let mut kernel = stand(Vec::new());
        let mut asked = |verdicts: Vec<[u32; 2]>| {
            kernel.reattached = Ok(Reattached {
                verdicts,
                ..seen.clone()
            });
            match about_with("xdp-reattached", &[], &mut kernel) {
                Some(Answer::Failed(why)) => why,
                other => format!("{other:?}"),
            }
        };
        assert_eq!(asked(right.clone()), "Some(Ok)");
        let said = format!("; the rounds said: {}", said_taken_off().trim());
        // The VLAN's entry left behind its interface: the port passes its
        // frames under protections that went with it.
        let mut left = right.clone();
        left[1] = [PASS, PASS];
        assert_eq!(
            asked(left),
            format!(
                "after the VLAN's interface detached, a martian tagged for VLAN 30 on \
                 atomos-probe was passed, not dropped{said}"
            )
        );
        // The VLAN's interface still standing aside for a port gone.
        let mut aside = right.clone();
        aside[3] = [PASS, PASS];
        assert_eq!(
            asked(aside),
            format!(
                "after the port detached, a martian untagged on atomos-probe-v was passed, not \
                 dropped{said}"
            )
        );
        // A round that did not stack the port's VLAN again.
        let mut unstacked = right.clone();
        unstacked[4] = [DROP, DROP];
        assert_eq!(
            asked(unstacked),
            format!(
                "after the round that attached the port again, a martian untagged on \
                 atomos-probe-v was dropped, not passed{said}"
            )
        );
        let mut odd = right.clone();
        odd[0] = [DROP, 7];
        assert_eq!(
            asked(odd),
            format!(
                "after the first round, a martian untagged on atomos-probe-v was given 7, not \
                 passed{said}"
            )
        );
        assert_eq!(
            asked(right[..5].to_vec()),
            "the program was asked its verdicts at 5 steps of 6"
        );
    }

    #[test]
    fn a_link_the_kernel_took_off_is_attached_again_by_the_next_round_and_said() {
        let seen = Reattached {
            attached: SHOWN.to_owned(),
            taken: BARE.to_owned(),
            again: SHOWN.to_owned(),
            verdicts: STEPS.iter().map(|(_, verdicts)| *verdicts).collect(),
            said: said_taken_off(),
        };
        let mut kernel = stand(Vec::new());
        let mut asked = |seen: Result<Reattached, String>| {
            kernel.reattached = seen;
            match about_with("xdp-reattached", &[], &mut kernel) {
                Some(Answer::Failed(why)) => why,
                other => format!("{other:?}"),
            }
        };
        assert_eq!(asked(Ok(seen.clone())), "Some(Ok)");
        assert_eq!(asked(Err("no object".to_owned())), "not asked: no object");
        let why = asked(Ok(Reattached {
            attached: BARE.to_owned(),
            said: "<3>atomos-node: the ingress program is not attached".to_owned(),
            ..seen.clone()
        }));
        assert!(
            why.starts_with("atomos-node's round did not attach the program to atomos-probe: 9:")
                && why.ends_with("it said: <3>atomos-node: the ingress program is not attached"),
            "{why}"
        );
        // Another program than the image's is not the image's attached.
        let other = SHOWN.replace("atomos_ingress", "other");
        let why = asked(Ok(Reattached {
            attached: other.clone(),
            ..seen.clone()
        }));
        assert!(
            why.starts_with("atomos-node's round did not attach"),
            "{why}"
        );
        let why = asked(Ok(Reattached {
            taken: SHOWN.to_owned(),
            ..seen.clone()
        }));
        assert!(
            why.starts_with(
                "atomos-probe, made again, still runs an XDP program, so no link was \
                             taken off: 3: lan:"
            ),
            "{why}"
        );
        let why = asked(Ok(Reattached {
            again: other,
            ..seen.clone()
        }));
        assert!(
            why.starts_with(
                "the kernel took the link off atomos-probe, and atomos-node's next \
                             round did not attach the program again: 3: lan:"
            ),
            "{why}"
        );
        let why = asked(Ok(Reattached {
            said: "<5>atomos-node: the ingress program is attached".to_owned(),
            ..seen.clone()
        }));
        assert_eq!(
            why,
            "the program runs on atomos-probe again, but the round did not say the kernel had \
             taken it off atomos-probe; it said: <5>atomos-node: the ingress program is attached"
        );
        let said = format!(
            "<4>atomos-node: {}",
            atomos_node::program::taken_off("atomos-probe")
        );
        let why = asked(Ok(Reattached {
            said: said.clone(),
            ..seen
        }));
        assert_eq!(
            why,
            format!(
                "the program runs on atomos-probe again, but the round did not say the kernel \
                 had taken it off atomos-probe-v; it said: {said}"
            )
        );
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
        assert!(why.contains(atomos_node::xdp::layout::OBJECT), "{why}");
    }

    #[test]
    fn asked_where_the_image_s_object_is_not_nothing_is_reattached_and_it_says_so() {
        // Loaded first, before any interface is made: on a machine that is
        // no image, nothing is made, and the failure names the object.
        let Some(Answer::Failed(why)) = about("xdp-reattached", &[]) else {
            panic!("a failure");
        };
        assert!(why.contains(atomos_node::xdp::layout::OBJECT), "{why}");
    }

    #[test]
    fn a_kind_of_another_s_or_the_wrong_fields_is_not_the_ingress_program_s() {
        assert_eq!(about("file-equals", &["/etc/hostname", "gw"]), None);
        assert_eq!(
            about_with("xdp-attached", &[], &mut stand(Vec::new())),
            None
        );
        assert_eq!(
            about_with("xdp-reattached", &["lan"], &mut stand(Vec::new())),
            None
        );
    }
}
