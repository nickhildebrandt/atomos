// SPDX-License-Identifier: Apache-2.0

//! What `atomos test` puts together before it starts anything: a wire for
//! each network of the image under test, the image's card on it where its
//! binding looks for one, the prober's card at the other end, and how much
//! memory the image gets.
//!
//! All of it from what the image carries, and all of it refused here, before
//! a machine starts, where a virtual machine cannot be given it: a machine
//! that boots with a card in the wrong place answers every claim about that
//! network wrongly, and nothing it says would show why.

use atomos_config::expectations::wire::{Binding, Error as Unread, NETWORKS, Network};
use atomos_config::schema::networks::Addressing;
use atomos_qemu::machine::{FIRST_SLOT, HardwareAddress, LAST_SLOT};

/// Where the image's card on a wire goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Placed {
    /// Wherever QEMU puts it: the image binds the network to its hardware
    /// address.
    Anywhere,
    /// In this slot of the first bus, which the image binds the network to.
    Slot(u8),
}

/// One wire between the image and the prober, and the networks on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Wire {
    /// Where the image's card goes.
    pub(crate) placed: Placed,
    /// The image's card's hardware address: the one it is bound to, or one
    /// of this command's own for a card bound by its slot.
    pub(crate) card: String,
    /// The prober's card's hardware address.
    pub(crate) prober: String,
    /// The networks it carries, each with whether it arrives tagged with its
    /// VLAN id: one, or a trunk.
    pub(crate) carries: Vec<(String, bool)>,
}

/// How many networks the wires carry between them.
pub(crate) fn networks(wires: &[Wire]) -> usize {
    wires.iter().map(|wire| wire.carries.len()).sum()
}

/// A machine's networks refused: `why`, said after the machine's name, as
/// every reader of the networks of a machine under test says it.
pub(crate) fn networks_refused<M, W>(machine: M) -> impl Fn(W) -> atomos_error::Error
where
    M: std::fmt::Display,
    W: std::fmt::Display,
{
    move |why| atomos_error::Error::message(format!("{machine}: its networks, {why}"))
}

/// What binds a network an image was built without the socket of, as a
/// refusal of [`wires`] and [`radios`] names it: the machine built again with
/// its settings file, the one whose `hostname` is its name, whose `networks`
/// bind each to its socket -- or with a `socket:` at the network's entry in
/// its configuration (roadmap M3.198).
const REBUILT: &str = "build it again with `--settings` naming the settings file whose \
                       `hostname` is the machine's name, whose `networks` bind each to its \
                       socket, or with a `socket:` at the network's entry in its configuration";

/// The wires for these bindings: one per socket, with every network the
/// socket carries on it.
///
/// # Errors
///
/// What a virtual machine cannot be given, naming the network: a network
/// bound to nothing, or to a slot that is not on the first bus as a device's
/// first function, or to a bond; two networks that both arrive untagged on
/// one socket.
pub(crate) fn wires(bindings: &[Binding]) -> Result<Vec<Wire>, String> {
    wires_beside(bindings, &mut Vec::new())
}

/// [`wires`], for one machine of several: the hardware addresses of the
/// others' cards `taken` already, and this one's added to it.
///
/// # Errors
///
/// As [`wires`].
pub(crate) fn wires_beside(
    bindings: &[Binding],
    taken: &mut Vec<String>,
) -> Result<Vec<Wire>, String> {
    taken.extend(
        bindings
            .iter()
            .filter_map(|binding| binding.socket.clone())
            .filter(|socket| hardware(socket)),
    );
    let mut wires: Vec<Wire> = Vec::with_capacity(bindings.len());
    let mut sockets: Vec<&str> = Vec::with_capacity(bindings.len());
    for binding in bindings {
        let network = &binding.network;
        let Some(socket) = &binding.socket else {
            return Err(format!(
                "the network {network} is bound to no socket, so the image does not know which \
                 card it is on, and the test does not boot it: {REBUILT}"
            ));
        };
        // A second network on a socket: a trunk, on the wire the first made.
        if let Some(index) = sockets.iter().position(|seen| *seen == socket.as_str()) {
            let wire = &mut wires[index];
            if !binding.tagged
                && let Some((other, _)) = wire.carries.iter().find(|(_, tagged)| !tagged)
            {
                return Err(format!(
                    "the networks {other} and {network} both arrive untagged on {socket}, and \
                     a wire carries one network untagged"
                ));
            }
            wire.carries.push((network.clone(), binding.tagged));
            continue;
        }
        let placed = if hardware(socket) {
            Placed::Anywhere
        } else if let Some(slot) = slot(socket) {
            Placed::Slot(slot)
        } else if socket.starts_with("pci-") {
            return Err(format!(
                "the network {network} is bound to {socket}, a slot a virtual machine is not \
                 given here: only a device on the first bus, pci-0000:00:<device>.0, with the \
                 device between 02 and 1f"
            ));
        } else {
            return Err(format!(
                "the network {network} is on the bond {socket}, whose sockets the prober does \
                 not stand on yet"
            ));
        };
        let card = match placed {
            Placed::Anywhere => socket.clone(),
            Placed::Slot(_) => fresh(taken, 0xa0)?,
        };
        wires.push(Wire {
            placed,
            card,
            prober: fresh(taken, 0xa1)?,
            carries: vec![(network.clone(), binding.tagged)],
        });
        sockets.push(socket);
    }
    Ok(wires)
}

/// A segment of a project's test world
/// ([the plan](../../../../docs/planning/the-project-test-world.md), step 2):
/// one broadcast domain -- the wire of each machine that is on it, a switch
/// between them, and the prober's card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    /// What it is called: the network it carries untagged, or else the
    /// networks it carries tagged, joined by `+`.
    pub(crate) name: String,
    /// The networks it carries, each with whether it is tagged on it.
    pub(crate) carries: Vec<(String, bool)>,
    /// Each machine's wire on it: the machine's index, the wire's.
    pub(crate) ports: Vec<(usize, usize)>,
    /// The prober's card's hardware address.
    pub(crate) prober: String,
}

/// The segments the wires of a project's machines make, `machines` each a
/// machine's name and its wires: every wire carrying a network untagged on
/// that network's segment, with what it carries tagged; a wire of tagged
/// networks alone on theirs. The prober's card on each draws its hardware
/// address beside the machines' cards, which `taken` holds.
///
/// # Errors
///
/// A world a switch would have to be told about, naming both machines: a
/// network that arrives untagged on one and tagged on another, or on two
/// segments.
pub(crate) fn segments(
    machines: &[(&str, Vec<Wire>)],
    taken: &mut Vec<String>,
) -> Result<Vec<Segment>, String> {
    let mut segments: Vec<Segment> = Vec::new();
    // Each network once: on which segment, whether tagged, and whose wire
    // put it there.
    let mut seen: std::collections::BTreeMap<&str, (String, bool, &str)> =
        std::collections::BTreeMap::new();
    for (index, (machine, wires)) in machines.iter().enumerate() {
        for (at, wire) in wires.iter().enumerate() {
            let name = wire.carries.iter().find(|(_, tagged)| !tagged).map_or_else(
                || {
                    let mut tagged: Vec<&str> = wire
                        .carries
                        .iter()
                        .map(|(network, _)| network.as_str())
                        .collect();
                    tagged.sort_unstable();
                    tagged.join("+")
                },
                |(network, _)| network.clone(),
            );
            for (network, tagged) in &wire.carries {
                match seen.get(network.as_str()) {
                    Some((_, was, whose)) if was != tagged => {
                        let how = |tagged: bool| if tagged { "tagged" } else { "untagged" };
                        return Err(format!(
                            "{network} arrives {} on {whose}'s wire and {} on {machine}'s, and \
                             the test's switch is told no port's mode",
                            how(*was),
                            how(*tagged)
                        ));
                    }
                    Some((on, _, whose)) if *on != name => {
                        return Err(format!(
                            "{network} is on {whose}'s wire with {on} and on {machine}'s with \
                             {name}: two segments, which one network is not"
                        ));
                    }
                    Some(_) => {}
                    None => {
                        seen.insert(network, (name.clone(), *tagged, machine));
                    }
                }
            }
            // The one segment of the name: found, or added last.
            let found = segments.iter().position(|segment| segment.name == name);
            let one = found.unwrap_or_else(|| {
                segments.push(Segment {
                    name: name.clone(),
                    carries: Vec::new(),
                    ports: Vec::new(),
                    prober: String::new(),
                });
                segments.len() - 1
            });
            let segment = &mut segments[one];
            segment.ports.push((index, at));
            for carried in &wire.carries {
                if !segment.carries.contains(carried) {
                    segment.carries.push(carried.clone());
                }
            }
        }
    }
    for segment in &mut segments {
        segment.prober = fresh(taken, 0xa1)?;
    }
    Ok(segments)
}

/// A WLAN the image joins, as the test stands for its access point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Aerial {
    pub(crate) radio: atomos_config::expectations::wire::Radio,
    /// The hardware address of the radio the image binds the network to,
    /// which the machine's simulated radio takes on, so that the machine is
    /// bound as it ships.
    pub(crate) port: String,
    /// The card the test gives the machine for the access point's wire.
    pub(crate) wire: String,
}

/// The WLANs `radios` names, each with a wire of its own added to `wires`:
/// from a card of the test's in the machine, which the access point the
/// test stands for bridges its radio to, to the prober, which stands on the
/// network there as on any wire.
///
/// # Errors
///
/// A WLAN bound to nothing, as a wired network bound to nothing is, or to a
/// slot, which a simulated radio sits in none of.
pub(crate) fn radios(
    radios: &[atomos_config::expectations::wire::Radio],
    bindings: &[Binding],
    wires: &mut Vec<Wire>,
) -> Result<Vec<Aerial>, String> {
    let mut taken: Vec<String> = wires
        .iter()
        .flat_map(|wire| [wire.card.clone(), wire.prober.clone()])
        .collect();
    radios
        .iter()
        .map(|radio| {
            let network = &radio.network;
            let port = bindings
                .iter()
                .find(|binding| &binding.network == network)
                .and_then(|binding| binding.socket.clone())
                .ok_or_else(|| {
                    format!(
                        "the WLAN {network} is bound to no radio, so the image does not know \
                         which one it joins on, and the test does not boot it: {REBUILT}"
                    )
                })?;
            if !hardware(&port) {
                return Err(format!(
                    "the WLAN {network} is bound to {port}: the test stands for its radio \
                     with a simulated one, which sits in no slot -- bind the network by its \
                     radio's hardware address to test it"
                ));
            }
            let wire = fresh(&mut taken, 0xa2)?;
            wires.push(Wire {
                placed: Placed::Anywhere,
                card: wire.clone(),
                prober: fresh(&mut taken, 0xa1)?,
                carries: vec![(network.clone(), false)],
            });
            Ok(Aerial {
                radio: radio.clone(),
                port,
                wire,
            })
        })
        .collect()
}

/// The prober's wires file: a line per network -- the network, the hardware
/// address of the prober's card on its wire, and whether it is tagged there.
pub(crate) fn for_the_prober(wires: &[Wire]) -> String {
    let mut out = String::new();
    for wire in wires {
        for (network, tagged) in &wire.carries {
            out.push_str(network);
            out.push('\t');
            out.push_str(&wire.prober);
            out.push_str(if *tagged {
                "\ttagged\n"
            } else {
                "\tuntagged\n"
            });
        }
    }
    out
}

/// What of the world the test stands up the machine depends on: which of the
/// world's disturbances (Q-187) there is anything to do for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one thing of the world's, which a disturbance asks alone: no state among them"
)]
pub(crate) struct World {
    /// It dials a provider, which the test stands in front of.
    pub(crate) dials: bool,
    /// It joins a WLAN, whose access point the test stands for.
    pub(crate) aired: bool,
    /// It joins a network on a wire by DHCP, whose server the prober is.
    pub(crate) leases: bool,
    /// It carries a tunnel, whose prefixes its world lists: what a DHCP
    /// server's routes are aimed at (attack-r7-1).
    pub(crate) carries: bool,
    /// It joins a network on a wire by DHCP that is no way out (Q-330),
    /// whose server the prober is: one that answers as a hostile server
    /// there would (finding acts-r5-1).
    pub(crate) aside: bool,
    /// It joins a network on a wire by DHCP or PPPoE, where the prober is
    /// the resolver it is told of -- and the world's, where that network is
    /// its way out.
    pub(crate) resolves: bool,
    /// It goes out by several ways, each on a wire of its own, in the order
    /// their priorities say (Q-272): the first can fail, and the next take
    /// over.
    pub(crate) ways_out: bool,
    /// It is on a wire: a segment whose link the test can degrade
    /// (M3.175).
    pub(crate) wired: bool,
    /// Another member of its cluster is booted beside it, which can be
    /// taken away a while (decision 0148): not the hub that pulls it, whose
    /// line is asked meanwhile.
    pub(crate) member: bool,
    /// Every other member of its cluster is booted beside it, none of them
    /// the hub that pulls it: all can be stopped at once, and the machine
    /// started alone (decision 0148, amended 2026-12-27).
    pub(crate) alone: bool,
    /// It lives the long run the run was asked for, by its own word
    /// (`ATOMOS_TEST_LONG_RUN`, [`super::qemu::LongRun::asked`]), read as
    /// its world is made: the hours the clock every machine of its test
    /// shares passes.
    pub(crate) long_run: bool,
}

impl super::Carried {
    /// What of the world the test stands up the image depends on, with
    /// `neighbours` beside it: the networks one of them runs are theirs.
    ///
    /// # Errors
    ///
    /// A line of its networks file, or of a neighbour's, that is no
    /// network: said with the machine and the line's number.
    pub(super) fn world_beside(
        &self,
        neighbours: &[super::Neighbour],
    ) -> Result<World, atomos_error::Error> {
        let hub = self.hub.as_ref().map(|pulling| pulling.name.as_str());
        let beside = |name: &String| {
            Some(name.as_str()) != hub && neighbours.iter().any(|it| it.name == *name)
        };
        let member = self.cluster.iter().any(beside);
        let alone = !self.cluster.is_empty() && self.cluster.iter().all(beside);
        let theirs = super::neighbouring::run_beside(neighbours)?;
        let mut networks = String::new();
        for network in Network::all(&self.networks)
            .map_err(|why| atomos_error::Error::message(format!("its networks, {why}")))?
            .into_iter()
            .filter(|network| !theirs.contains_key(network.name))
        {
            let row = NETWORKS.write(network.columns())?;
            networks.push_str(&row);
            networks.push('\n');
        }
        let world = world(
            &networks,
            &self.wires,
            &self.world,
            !self.providers.is_empty(),
            !self.radios.is_empty(),
        )?;
        Ok(World {
            member,
            alone,
            long_run: super::qemu::LongRun::asked().is_some(),
            ..world
        })
    }
}

/// What the test fails of a machine with several ways out (Q-272), and how
/// it sees the machine go out by the next: the card of the first, the
/// first's name and the next's, and an address of the world's -- a
/// resolver it forwards to, which the world answers at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Failover {
    /// The index of the first way out's card among the image's.
    pub(crate) card: usize,
    /// The way out taken while it can be.
    pub(crate) first: String,
    /// The one taken when it cannot.
    pub(crate) next: String,
    /// Where the world answers, through whichever is taken.
    pub(crate) world: std::net::Ipv4Addr,
}

/// The ways out of a networks file on the wires the test gives it, in their
/// order: each a consumer's network with its place among several, its
/// `priority` (Q-272), and the index of the wire it is on.
fn ways_out<'a>(networks: &'a str, wires: &[Wire]) -> Result<Vec<(u8, &'a str, usize)>, Unread> {
    let mut out: Vec<(u8, &str, usize)> = Network::all(networks)?
        .into_iter()
        .filter_map(|network| {
            let Network {
                name,
                role: "consumer",
                priority,
                ..
            } = network
            else {
                return None;
            };
            let place = priority.parse::<u8>().ok()?;
            let card = wires
                .iter()
                .position(|wire| wire.carries.iter().any(|(on, _)| on == name))?;
            Some((place, name, card))
        })
        .collect();
    out.sort_unstable();
    Ok(out)
}

/// What the test fails of a machine whose networks file is `networks` and
/// whose world file is `world`, where it goes out by several ways, each on
/// a wire of its own, and forwards to a resolver of the world's: none
/// elsewhere.
///
/// # Errors
///
/// [`Unread`]: a line of `networks` that is no network.
pub(crate) fn failover(
    networks: &str,
    wires: &[Wire],
    world: &str,
) -> Result<Option<Failover>, Unread> {
    let ways = ways_out(networks, wires)?;
    let [(_, first, card), (_, next, theirs), ..] = ways[..] else {
        return Ok(None);
    };
    let Some(resolver) = atomos_config::expectations::wire::world_read(world)
        .ok()
        .and_then(|read| {
            read.resolvers
                .into_iter()
                .find_map(|resolver| resolver.address.parse().ok())
        })
    else {
        return Ok(None);
    };
    Ok((card != theirs).then(|| Failover {
        card,
        first: first.to_owned(),
        next: next.to_owned(),
        world: resolver,
    }))
}

/// What of the world the machine depends on: from its networks file, as
/// the image carries it, the wires the test gives it, its world file,
/// whether it dials and whether it joins a WLAN.
///
/// # Errors
///
/// [`Unread`]: a line of `networks` that is no network.
pub(crate) fn world(
    networks: &str,
    wires: &[Wire],
    beyond: &str,
    dials: bool,
    aired: bool,
) -> Result<World, Unread> {
    let on_a_wire = |name: &str| {
        wires
            .iter()
            .any(|wire| wire.carries.iter().any(|(on, _)| on == name))
    };
    let mut world = World {
        dials,
        aired,
        wired: !wires.is_empty(),
        ..World::default()
    };
    for network in Network::all(networks)? {
        let Network {
            name,
            role: "consumer",
            address,
            internet,
            ..
        } = network
        else {
            continue;
        };
        if !on_a_wire(name) {
            continue;
        }
        // The column as the image's file writes a network's addressing.
        let address = address.parse::<Addressing>();
        world.leases |= address == Ok(Addressing::Dhcp);
        // `-`: the internet is not behind it.
        world.aside |= address == Ok(Addressing::Dhcp) && internet == "-";
        world.resolves |= address.is_ok_and(|address| address.fixed().is_none());
    }
    world.ways_out = failover(networks, wires, beyond)?.is_some();
    world.carries = atomos_config::expectations::wire::world_read(beyond)
        .is_ok_and(|read| !read.carried.is_empty());
    Ok(world)
}

/// How many mebibytes an image of a UKI of `uki` bytes gets: the memory its
/// image needs at its minimum (`atomos_config::requirements`), raised to
/// `at_least` bytes where that is more, in whole mebibytes rounded up -- so
/// that every test boots an image in exactly what its version needs and its
/// running version holds the machine to. `at_least` is the larger of the
/// minimum its build's record says, every built part it carries counted
/// (decision 0099), and the `floor` its machine is held to (Q-513,
/// `updates:hardware`); `0` for a disk that carries neither, which boots in
/// what the system itself needs.
pub(crate) fn memory(uki: u64, at_least: u64) -> std::num::NonZeroU64 {
    // What the UKI needs is whole quarters of a gibibyte already.
    let mebibytes =
        (atomos_config::requirements::memory(uki) >> 20).max(at_least.div_ceil(1 << 20));
    // Never none -- every image needs what it runs in -- and said so by
    // the type rather than by a branch no image takes.
    std::num::NonZeroU64::MIN.saturating_add(mebibytes.saturating_sub(1))
}

/// What [`memory`] raises an image to at least: the minimum its build's
/// record says (decision 0099), or the `floor` its machine is held to
/// (Q-513), whichever is more; the floor alone for a disk, which carries no
/// record.
pub(crate) fn at_least(minimum: Option<u64>, floor: u64) -> u64 {
    minimum.unwrap_or_default().max(floor)
}

/// A hardware address as the settings write one, and the machine's
/// description takes one: [`atomos_qemu::machine::HardwareAddress`].
fn hardware(socket: &str) -> bool {
    socket.parse::<HardwareAddress>().is_ok()
}

/// The device of a slot on the first bus, as its first function:
/// `pci-0000:00:10.0` is 0x10. Nothing for any other slot, or for one no
/// card can be bound to ([`atomos_qemu::machine::FIRST_SLOT`] to
/// [`atomos_qemu::machine::LAST_SLOT`]).
fn slot(socket: &str) -> Option<u8> {
    let device = socket.strip_prefix("pci-0000:00:")?.strip_suffix(".0")?;
    if device.len() != 2 {
        return None;
    }
    u8::from_str_radix(device, 16)
        .ok()
        .filter(|device| (FIRST_SLOT..=LAST_SLOT).contains(device))
}

/// A hardware address of this command's own, in QEMU's locally administered
/// range and with `kind` saying whose card it is, that no card has yet: the
/// first of the 65,536 its last two bytes number, taken once given.
///
/// # Errors
///
/// Every address of `kind` is taken.
fn fresh(taken: &mut Vec<String>, kind: u8) -> Result<String, String> {
    let held: std::collections::BTreeSet<&str> = taken.iter().map(String::as_str).collect();
    let free = (0..=u16::MAX)
        .map(|index| {
            let [high, low] = index.to_be_bytes();
            format!("52:54:00:{kind:02x}:{high:02x}:{low:02x}")
        })
        .find(|address| !held.contains(address.as_str()));
    let Some(address) = free else {
        return Err(format!(
            "every one of the 65,536 hardware addresses of kind {kind:02x} is taken"
        ));
    };
    taken.push(address.clone());
    Ok(address)
}

#[cfg(test)]
mod tests {
    use atomos_config::expectations::wire::Binding;

    use super::{
        Placed, World, at_least, for_the_prober, fresh, memory, networks, radios, segments, wires,
        wires_beside, world,
    };

    #[test]
    fn the_wires_of_a_project_s_machines_make_its_segments() {
        // The wired project: the router on its way out and a trunk to the
        // client, which carries `private` untagged and `guests` tagged, as
        // the client's trunk does -- both in slots, which the command gives
        // addresses of its own, never one twice.
        let mut taken = Vec::new();
        let router = wires_beside(
            &[
                bound("uplink", Some("52:54:00:00:01:01"), false),
                bound("private", Some("pci-0000:00:10.0"), false),
                bound("guests", Some("pci-0000:00:10.0"), true),
            ],
            &mut taken,
        )
        .expect("the router's wires");
        let client = wires_beside(
            &[
                bound("private", Some("pci-0000:00:10.0"), false),
                bound("guests", Some("pci-0000:00:10.0"), true),
            ],
            &mut taken,
        )
        .expect("the client's wires");
        assert_ne!(router[1].card, client[0].card, "one segment, two cards");
        let made =
            segments(&[("router", router), ("client", client)], &mut taken).expect("its segments");
        let named: Vec<(&str, &[(usize, usize)])> = made
            .iter()
            .map(|segment| (segment.name.as_str(), segment.ports.as_slice()))
            .collect();
        assert_eq!(
            named,
            [
                ("uplink", &[(0, 0)][..]),
                ("private", &[(0, 1), (1, 0)][..])
            ]
        );
        assert_eq!(
            made[1].carries,
            [("private".to_owned(), false), ("guests".to_owned(), true)]
        );
        // The prober's cards, one a segment, no card's address.
        assert_ne!(made[0].prober, made[1].prober);
        let cards = taken.iter().filter(|card| **card == made[0].prober).count();
        assert_eq!(cards, 1, "{taken:?}");

        // Tagged networks alone are a segment of their own, by their names.
        let lab = wires(&[
            bound("lab", Some("52:54:00:00:03:01"), true),
            bound("cams", Some("52:54:00:00:03:01"), true),
        ])
        .expect("a trunk of tagged networks");
        let alone = segments(&[("switch", lab)], &mut Vec::new()).expect("one segment");
        assert_eq!(alone[0].name, "cams+lab");
    }

    #[test]
    fn a_world_a_switch_would_have_to_be_told_about_is_refused() {
        let one = |network: &str, tagged: bool| {
            wires(&[bound(network, Some("52:54:00:00:04:01"), tagged)]).expect("a wire")
        };
        // Tagged here, untagged there.
        let why = segments(
            &[
                ("router", one("guests", false)),
                ("desk", one("guests", true)),
            ],
            &mut Vec::new(),
        )
        .expect_err("refused");
        assert!(
            why.contains("guests arrives untagged on router's wire and tagged on desk's"),
            "{why}"
        );
        // One network on two segments.
        let trunk = wires(&[
            bound("private", Some("52:54:00:00:05:01"), false),
            bound("guests", Some("52:54:00:00:05:01"), true),
        ])
        .expect("a trunk");
        let other = wires(&[
            bound("office", Some("52:54:00:00:06:01"), false),
            bound("guests", Some("52:54:00:00:06:01"), true),
        ])
        .expect("another trunk");
        let why =
            segments(&[("router", trunk), ("desk", other)], &mut Vec::new()).expect_err("refused");
        assert!(why.contains("two segments"), "{why}");
    }

    fn bound(network: &str, socket: Option<&str>, tagged: bool) -> Binding {
        Binding {
            network: network.to_owned(),
            socket: socket.map(str::to_owned),
            tagged,
        }
    }

    #[test]
    fn a_network_bound_by_its_slot_gets_a_card_there_and_one_bound_by_address_that_address() {
        let wires = wires(&[
            bound("uplink", Some("pci-0000:00:10.0"), false),
            bound("private", Some("52:54:00:00:30:02"), true),
        ])
        .expect("wired");
        assert_eq!(wires[0].placed, Placed::Slot(0x10));
        assert_eq!(wires[0].card, "52:54:00:a0:00:00");
        assert_eq!(wires[1].placed, Placed::Anywhere);
        assert_eq!(wires[1].card, "52:54:00:00:30:02");
        assert_eq!(wires[1].carries, [("private".to_owned(), true)]);
        assert_eq!(
            for_the_prober(&wires),
            "uplink\t52:54:00:a1:00:00\tuntagged\nprivate\t52:54:00:a1:00:01\ttagged\n"
        );
    }

    #[test]
    fn a_wlan_gets_a_wire_of_its_own_from_the_access_point_the_test_stands_for() {
        // The machine's card on it is the access point's, which bridges the
        // air to the prober: anywhere, and with addresses no other card has.
        let mut wired = wires(&[bound("office", Some("pci-0000:00:10.0"), false)]).expect("wired");
        let shop = atomos_config::expectations::wire::Radio {
            network: "shop".to_owned(),
            ssid: "Shop Floor".to_owned(),
            entry: "shop-wifi".to_owned(),
            place: "networks.wifi.passphrase:6:19".parse().expect("an origin"),
        };
        let aired = radios(
            std::slice::from_ref(&shop),
            &[bound("shop", Some("3c:22:fb:5a:10:01"), false)],
            &mut wired,
        )
        .expect("aired");
        assert_eq!(aired[0].port, "3c:22:fb:5a:10:01");
        assert_eq!(aired[0].wire, "52:54:00:a2:00:00");
        assert_eq!(wired.len(), 2);
        assert_eq!(wired[1].placed, Placed::Anywhere);
        assert_eq!(wired[1].card, aired[0].wire);
        assert_eq!(wired[1].carries, [("shop".to_owned(), false)]);
        assert_ne!(
            wired[1].prober, wired[0].prober,
            "a card of the prober's own"
        );

        // Bound to nothing, or to a slot, a radio cannot be stood for.
        for (socket, why) in [
            (None, "bound to no radio"),
            (Some("pci-0000:00:14.3"), "sits in no slot"),
        ] {
            let mut wired = Vec::new();
            let refused = radios(
                std::slice::from_ref(&shop),
                &[bound("shop", socket, false)],
                &mut wired,
            )
            .expect_err("refused");
            assert!(refused.contains(why), "{refused:?}");
            assert!(wired.is_empty(), "no wire for what is refused");
        }
    }

    #[test]
    fn the_first_of_several_ways_out_is_failed_and_the_world_asked_at_its_resolver() {
        // Fibre before LTE (Q-272), each on a socket of its own, written in
        // another order than their places.
        let wired = wires(&[
            bound("lte", Some("52:54:00:00:41:02"), false),
            bound("fibre", Some("52:54:00:00:41:01"), false),
            bound("lan", Some("52:54:00:00:41:03"), false),
        ])
        .expect("wired");
        let networks = "lte\tconsumer\tdhcp\t-\toutbound\t-\t52:54:00:00:41:02\tuntagged\t\
                        100.70.0.0/24\t2\n\
                        fibre\tconsumer\t198.51.100.20/24\t-\texposed\t-\t52:54:00:00:41:01\t\
                        untagged\t-\t1\n\
                        lan\tprovider\t192.168.41.1/24\t41\t-\t-\t52:54:00:00:41:03\tuntagged\t-\t-\n";
        let world_file = "clock\tptbtime1.ptb.de\nresolver\t9.9.9.9\tdns.quad9.net\n\
                          resolver\t149.112.112.112\tdns.quad9.net\n";
        let read = |networks: &str, wires: &[super::Wire]| {
            world(networks, wires, world_file, false, false).expect("networks")
        };
        assert!(read(networks, &wired).ways_out);
        let fibre = wired
            .iter()
            .position(|wire| wire.carries.iter().any(|(on, _)| on == "fibre"))
            .expect("fibre's wire");
        assert_eq!(
            super::failover(networks, &wired, world_file),
            Ok(Some(super::Failover {
                card: fibre,
                first: "fibre".to_owned(),
                next: "lte".to_owned(),
                world: std::net::Ipv4Addr::new(9, 9, 9, 9),
            }))
        );
        // Nothing to ask the world at, and nothing failed.
        assert_eq!(
            super::failover(networks, &wired, "clock\tptbtime1.ptb.de\n"),
            Ok(None)
        );
        // One way out has no next.
        let one = "fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t-\n";
        assert!(!read(one, &wired).ways_out);
        assert_eq!(super::failover(one, &wired, world_file), Ok(None));
        // Two ways out on one socket go down together: neither is the next.
        let trunk = wires(&[
            bound("fibre", Some("52:54:00:00:41:01"), false),
            bound("lte", Some("52:54:00:00:41:01"), true),
        ])
        .expect("one trunk");
        let tagged = "fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                      lte\tconsumer\tdhcp\t42\toutbound\t-\t52:54:00:00:41:01\ttagged\t-\t2\n";
        assert_eq!(super::failover(tagged, &trunk, world_file), Ok(None));
        assert!(!read(tagged, &trunk).ways_out);
    }

    /// Verifies: REQ-CI-6087. Technique: partition over a networks file's
    /// lines -- a row of its ten columns, then one of eleven and one of two.
    /// Oracle: specification (docs/boot/testd.md, "The networks beside it":
    /// ten columns a line; a line of another form is said by its number,
    /// never passed over as no network).
    #[test]
    fn a_networks_line_of_another_form_fails_the_plan_by_its_number() {
        let row = "fibre\tconsumer\tdhcp\t-\texposed\t-\t-\t-\t-\t1\n";
        for (wrong, said) in [
            (
                "lte\tconsumer\tdhcp\t-\toutbound\t-\t-\t-\t-\t2\televenth\n",
                "line 2 has more columns than its 10, from `eleventh` on",
            ),
            (
                "lte\tconsumer\n",
                "line 2 has no column `address`: write it, a tab before it",
            ),
        ] {
            let networks = format!("{row}{wrong}");
            let refused = world(&networks, &[], "", false, false).expect_err("no network");
            assert_eq!(atomos_error::said(&refused), said);
            assert_eq!(
                super::failover(&networks, &[], "").map_err(|refused| atomos_error::said(&refused)),
                Err(said.to_owned())
            );
        }
    }

    #[test]
    fn what_of_the_world_a_machine_depends_on_is_read_from_its_networks_on_wires() {
        // The prober serves DHCP where the machine joins a network by it,
        // and names a resolver there and beyond a provider; a network the
        // machine runs is its own, and one on no wire is nobody's.
        let wired = wires(&[
            bound("uplink", Some("pci-0000:00:10.0"), false),
            bound("private", Some("52:54:00:00:30:02"), false),
        ])
        .expect("wired");
        let networks = "uplink\tconsumer\tdhcp\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n\
                        private\tprovider\t192.168.10.1/24\t-\t-\t192.168.10.100-192.168.10.200\t\
                        52:54:00:00:30:02\tuntagged\t-\t-\n\
                        lab\tconsumer\tdhcp\t-\t-\t-\t-\t-\t-\t-\n";
        assert_eq!(
            world(networks, &wired, "", false, false),
            Ok(World {
                dials: false,
                aired: false,
                leases: true,
                carries: false,
                aside: false,
                resolves: true,
                ways_out: false,
                wired: true,
                member: false,
                alone: false,
                long_run: false,
            })
        );
        let dialling = "uplink\tconsumer\tpppoe\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n";
        assert_eq!(
            world(dialling, &wired, "", true, true),
            Ok(World {
                dials: true,
                aired: true,
                leases: false,
                carries: false,
                aside: false,
                resolves: true,
                ways_out: false,
                wired: true,
                member: false,
                alone: false,
                long_run: false,
            })
        );
        // The DHCP network on no wire is nobody's to take away.
        assert_eq!(
            world(
                "lab\tconsumer\tdhcp\t-\t-\t-\t-\t-\t-\t-\n",
                &wired,
                "",
                false,
                false
            ),
            Ok(World {
                wired: true,
                ..World::default()
            })
        );
        // A network it leases on, on a wire, that is no way out: its
        // server answers as a hostile one there would (finding acts-r5-1).
        let side = wires(&[
            bound("uplink", Some("pci-0000:00:10.0"), false),
            bound("storage", Some("pci-0000:00:11.0"), false),
        ])
        .expect("wired");
        assert_eq!(
            world(
                "uplink\tconsumer\tdhcp\t-\toutbound\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n\
                 storage\tconsumer\tdhcp\t-\t-\t-\tpci-0000:00:11.0\tuntagged\t-\t-\n",
                &side,
                "",
                false,
                false
            ),
            Ok(World {
                leases: true,
                aside: true,
                resolves: true,
                wired: true,
                ..World::default()
            })
        );
        // A machine on no wire is on no segment a link could be degraded
        // on.
        assert_eq!(world("", &[], "", false, false), Ok(World::default()));
        // A tunnel's prefixes in its world: what a server's routes are
        // aimed at (attack-r7-1); a world that does not read carries none.
        assert_eq!(
            world("", &[], "carried\tvpn\t10.99.0.0/24\n", false, false),
            Ok(World {
                carries: true,
                ..World::default()
            })
        );
        assert_eq!(
            world("", &[], "carried\tvpn\n", false, false),
            Ok(World::default())
        );
    }

    #[test]
    fn an_address_of_this_command_s_own_is_never_one_the_image_is_bound_to() {
        let wires = wires(&[
            bound("uplink", Some("pci-0000:00:10.0"), false),
            bound("lan", Some("52:54:00:a0:00:00"), false),
        ])
        .expect("wired");
        assert_eq!(
            wires[0].card, "52:54:00:a0:00:01",
            "the bound one is skipped"
        );
        assert_eq!(wires[1].card, "52:54:00:a0:00:00");
    }

    #[test]
    fn what_a_virtual_machine_cannot_be_given_is_refused_naming_the_network() {
        let refused = |bindings: &[Binding]| wires(bindings).expect_err("refused");
        assert_eq!(
            refused(&[bound("lan", None, false)]),
            "the network lan is bound to no socket, so the image does not know which card it is \
             on, and the test does not boot it: build it again with `--settings` naming the \
             settings file whose `hostname` is the machine's name, whose `networks` bind each to \
             its socket, or with a `socket:` at the network's entry in its configuration"
        );
        for socket in [
            "pci-0000:03:00.0",
            "pci-0000:00:10.1",
            "pci-0001:00:10.0",
            "pci-0000:00:01.0",
            // Q35's ISA bridge, where a machine on enrolled firmware has it.
            "pci-0000:00:1f.0",
            "pci-0000:00:1g.0",
            // A device of three digits, which the first bus has none of.
            "pci-0000:00:010.0",
        ] {
            let why = refused(&[bound("lan", Some(socket), false)]);
            assert!(
                why.contains("a slot a virtual machine is not given"),
                "{socket}: {why}"
            );
        }
        assert!(refused(&[bound("lan", Some("bond0"), false)]).contains("the bond bond0"));
        assert!(
            refused(&[
                bound("one", Some("pci-0000:00:10.0"), false),
                bound("two", Some("pci-0000:00:10.0"), false),
            ])
            .starts_with("the networks one and two both arrive untagged on pci-0000:00:10.0")
        );
    }

    #[test]
    fn networks_on_one_socket_are_one_wire_and_a_line_each_for_the_prober() {
        let wired = wires(&[
            bound("private", Some("pci-0000:00:11.0"), false),
            bound("uplink", Some("pci-0000:00:10.0"), false),
            bound("voice", Some("pci-0000:00:11.0"), true),
            bound("guests", Some("pci-0000:00:11.0"), true),
        ])
        .expect("a trunk");
        assert_eq!(wired.len(), 2, "two wires: {wired:?}");
        assert_eq!(wired[0].placed, Placed::Slot(0x11));
        assert_eq!(
            wired[0].carries,
            [
                ("private".to_owned(), false),
                ("voice".to_owned(), true),
                ("guests".to_owned(), true)
            ]
        );
        assert_eq!(networks(&wired), 4);
        assert_eq!(
            for_the_prober(&wired),
            "private\t52:54:00:a1:00:00\tuntagged\nvoice\t52:54:00:a1:00:00\ttagged\n\
             guests\t52:54:00:a1:00:00\ttagged\nuplink\t52:54:00:a1:00:01\tuntagged\n"
        );
    }

    #[test]
    fn an_image_gets_its_uki_three_times_and_the_rest_of_the_machine_in_quarters() {
        // Decision 0061: the system is read from its disk, and the UKI is a
        // kernel, a small initramfs and a command line; beside it three
        // times, the rest of the machine as measured (measurement 0240) with
        // what it holds of the memory, in quarters of a gibibyte. Technique:
        // boundary values at a quarter's edge.
        let memory = |uki| memory(uki, 0).get();
        let rest = atomos_config::requirements::THE_REST.share(1);
        let grows = atomos_config::requirements::THE_REST_GROWS;
        let whole = |bytes| atomos_config::requirements::held_whole(&[grows], bytes);
        let quarters = |bytes: u64| bytes.div_ceil(256 << 20) * 256;
        assert_eq!(memory(0), quarters(whole(rest)), "the rest alone");
        // The most a UKI three times fits in the rest's last quarter beside
        // what the rest holds of that quarter, and a byte more, which needs
        // another.
        let last = quarters(whole(rest)) << 20;
        let room = last - grows.of(last) - rest;
        assert_eq!(memory(room / 3), quarters(whole(rest)));
        assert_eq!(memory(room / 3 + 1), quarters(whole(rest)) + 256);
        assert_eq!(
            memory(40_100_000),
            quarters(whole(rest + 3 * 40_100_000)),
            "a UKI as measured: 40.1 MB"
        );
        // What a build recorded, where it needs more than the system, and
        // the floor its world holds the machine to.
        let recorded = |minimum, floor| super::memory(1, at_least(minimum, floor)).get();
        assert_eq!(recorded(None, 0), memory(1));
        assert_eq!(recorded(Some(3 << 30), 0), 3072, "a member of a cluster");
        assert_eq!(
            recorded(Some(512 << 20), 0),
            memory(1),
            "never below the system's"
        );
        assert_eq!(recorded(Some(0), 0), memory(1));
        assert_eq!(
            recorded(Some(1 << 30), 2 << 30),
            2048,
            "the floor, where it is more"
        );
        assert_eq!(
            memory(u64::MAX),
            (1 << 44) - 1,
            "saturated, never wrapped round"
        );
        // What its build's record says, every part it carries counted --
        // never less than the system's own.
        let system = memory(40_100_000);
        let more = (system + 512) << 20;
        assert_eq!(super::memory(40_100_000, more).get(), system + 512);
        assert_eq!(super::memory(40_100_000, 1 << 20).get(), system);
    }

    /// Verifies: REQ-PLANE-20. Technique: boundary-value. Oracle: specification.
    #[test]
    fn a_machine_held_to_a_floor_boots_in_it_where_it_is_more_than_its_uki_needs() {
        // Q-513: the Management Plane's machine, 16 GiB, whatever its UKI;
        // a floor below what the UKI needs changes nothing, and one that is
        // no whole mebibyte is rounded up to the next.
        let plane = atomos_config::requirements::PLANE_MEMORY;
        assert_eq!(memory(0, plane).get(), 16_384);
        assert_eq!(memory(150_000_000, plane).get(), 16_384);
        assert_eq!(memory(150_000_000, 1 << 30), memory(150_000_000, 0));
        assert_eq!(memory(0, plane + 1).get(), 16_385);
        assert_eq!(memory(u64::MAX, plane).get(), (1 << 44) - 1);
    }

    /// Verifies: REQ-PLANE-20. Technique: boundary-value. Oracle:
    /// specification.
    #[test]
    fn the_record_and_the_floor_raise_an_image_whichever_is_more() {
        // Decision 0099 and Q-513 at their bounds: a floor above the
        // record's minimum, one below it and one equal to it; a disk with no
        // record; and a minimum below and above what the UKI itself needs.
        let gib = 1_u64 << 30;
        assert_eq!(super::at_least(Some(gib), 2 * gib), 2 * gib);
        assert_eq!(super::at_least(Some(2 * gib), gib), 2 * gib);
        assert_eq!(super::at_least(Some(gib), gib), gib);
        assert_eq!(super::at_least(None, gib), gib);
        assert_eq!(super::at_least(None, 0), 0);
        let system = memory(40_100_000, 0).get();
        assert_eq!(
            memory(40_100_000, super::at_least(Some(1 << 20), 0)).get(),
            system
        );
        assert_eq!(
            memory(
                40_100_000,
                super::at_least(Some((system + 1) << 20), 1 << 20)
            )
            .get(),
            system + 1
        );
        assert_eq!(
            memory(
                40_100_000,
                super::at_least(Some(1 << 20), (system + 1) << 20)
            )
            .get(),
            system + 1
        );
    }

    #[test]
    fn a_fresh_address_is_one_no_card_has_past_a_full_block_too_and_none_when_all_are_taken() {
        // Technique: boundary value over `fresh` -- a block of 256 full, and
        // all 65,536 of a kind. Oracle: its contract -- an address of
        // `kind` no card has, taken once given, so that no two calls give
        // the same; none where every one is taken.
        let mut taken = vec!["52:54:00:a0:00:00".to_owned()];
        assert_eq!(fresh(&mut taken, 0xa0).as_deref(), Ok("52:54:00:a0:00:01"));
        assert_eq!(fresh(&mut taken, 0xa1).as_deref(), Ok("52:54:00:a1:00:00"));
        assert_eq!(taken.len(), 3);
        let mut full: Vec<String> = (0..=u8::MAX)
            .map(|index| format!("52:54:00:a2:00:{index:02x}"))
            .collect();
        let first = fresh(&mut full, 0xa2).expect("one free");
        let second = fresh(&mut full, 0xa2).expect("one free");
        assert_eq!(
            (first.as_str(), second.as_str()),
            ("52:54:00:a2:01:00", "52:54:00:a2:01:01")
        );
        assert_eq!(full.len(), 258);
        let mut every: Vec<String> = (0..=u16::MAX)
            .map(|index| {
                let [high, low] = index.to_be_bytes();
                format!("52:54:00:a3:{high:02x}:{low:02x}")
            })
            .collect();
        assert_eq!(
            fresh(&mut every, 0xa3),
            Err("every one of the 65,536 hardware addresses of kind a3 is taken".to_owned())
        );
        assert_eq!(every.len(), 65_536, "nothing taken");
    }

    #[test]
    fn the_help_of_memory_says_the_rule_the_memory_a_test_boots_in_follows() {
        // Requirement: `atomos test --memory` says the default it takes
        // without it (Q-289; decision 0061 part 2 removed the rule of
        // measurement 0089). Technique: boundary values of the UKI's size
        // where the memory steps -- its copies one byte below and one byte
        // above a step -- around a step itself, and the sizes measured.
        // Oracle: the help as a person reads it -- its two numbers, the
        // copies of the UKI and the step -- held by hand: the memory a
        // whole number of steps, no less than with no UKI, and a UKI a step
        // larger asks for as many steps more as it is held in copies.
        use clap::CommandFactory as _;

        let grammar = crate::command_line::arguments::Cli::command();
        let help = grammar
            .find_subcommand("test")
            .and_then(|test| {
                test.get_arguments()
                    .find(|argument| argument.get_long() == Some("memory"))
            })
            .and_then(clap::Arg::get_help)
            .map(ToString::to_string)
            .expect("`atomos test --memory` has its help");
        let numbers: Vec<u64> = help
            .split(|character: char| !character.is_ascii_digit())
            .filter_map(|word| word.parse().ok())
            .collect();
        let [copies, step] = numbers[..] else {
            panic!("two numbers in {help:?}");
        };
        let step_bytes = step << 20;
        let edge = step_bytes / copies;
        let least = memory(0, 0).get();
        for uki in [
            0,
            1,
            edge,
            edge + 1,
            step_bytes - 1,
            step_bytes,
            step_bytes + 1,
            40_100_000,
            150_000_000,
        ] {
            let said = memory(uki, 0).get();
            assert_eq!(said % step, 0, "a UKI of {uki} B: {help}");
            assert!(said >= least, "a UKI of {uki} B: {help}");
            assert!(
                memory(uki + step_bytes, 0).get() >= said + copies * step,
                "a UKI of {uki} B and a step more: {help}"
            );
        }
    }
}
