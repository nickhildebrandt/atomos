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

use atomos_config::expectations::wire::Binding;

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
                 card it is on: build it with --settings for this machine, or name the network's \
                 port in the configuration"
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
            Placed::Slot(_) => fresh(taken, 0xa0),
        };
        wires.push(Wire {
            placed,
            card,
            prober: fresh(taken, 0xa1),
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
            if !segments.iter().any(|segment| segment.name == name) {
                segments.push(Segment {
                    name: name.clone(),
                    carries: Vec::new(),
                    ports: Vec::new(),
                    prober: String::new(),
                });
            }
            let Some(segment) = segments.iter_mut().find(|segment| segment.name == name) else {
                continue;
            };
            segment.ports.push((index, at));
            for carried in &wire.carries {
                if !segment.carries.contains(carried) {
                    segment.carries.push(carried.clone());
                }
            }
        }
    }
    for segment in &mut segments {
        segment.prober = fresh(taken, 0xa1);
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
                         which one it joins on: build it with --settings for this machine, or \
                         name the network's port in the configuration"
                    )
                })?;
            if !hardware(&port) {
                return Err(format!(
                    "the WLAN {network} is bound to {port}: the test stands for its radio \
                     with a simulated one, which sits in no slot -- bind the network by its \
                     radio's hardware address to test it"
                ));
            }
            let wire = fresh(&mut taken, 0xa2);
            wires.push(Wire {
                placed: Placed::Anywhere,
                card: wire.clone(),
                prober: fresh(&mut taken, 0xa1),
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

/// The slot the image's disk goes in: the first one no card is bound to.
/// QEMU would otherwise put it in the first free slot when it reaches it,
/// which may be one a card is bound to and has not been put in yet.
pub(crate) fn disk_slot(wires: &[Wire]) -> Result<u8, String> {
    (FIRST_SLOT..=LAST_SLOT)
        .find(|slot| !wires.iter().any(|wire| wire.placed == Placed::Slot(*slot)))
        .ok_or_else(|| "every slot of the first bus is a card's, and the disk needs one".to_owned())
}

/// The slot the disk a machine starts from goes in, beside its own disk in
/// `disk`: the last one no card is bound to. After the image's own disk,
/// because the kernel names disks in the order of their slots and the image's
/// own must be `vda`, the name it has when it is alone, which its claims
/// about its partitions ask.
pub(crate) fn start_slot(wires: &[Wire], disk: u8) -> Result<u8, String> {
    (disk + 1..=LAST_SLOT)
        .rev()
        .find(|slot| !wires.iter().any(|wire| wire.placed == Placed::Slot(*slot)))
        .ok_or_else(|| {
            "every slot of the first bus after the disk's is a card's, and the disk the test \
             starts from needs one"
                .to_owned()
        })
}

/// The slot of the line to a machine's daemon, where it is asked on one
/// (docs/boot/testd.md, "Asked on its line"): the last no card is bound to
/// and no disk is in, so that no device moves for it.
pub(crate) fn asked_slot(wires: &[Wire], disks: &[u8]) -> Result<u8, String> {
    (FIRST_SLOT..=LAST_SLOT)
        .rev()
        .find(|slot| {
            !disks.contains(slot) && !wires.iter().any(|wire| wire.placed == Placed::Slot(*slot))
        })
        .ok_or_else(|| {
            "every slot of the first bus is a card's or a disk's, and the line to the daemon \
             needs one"
                .to_owned()
        })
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
    /// It joins a network on a wire by DHCP or PPPoE, where the prober is
    /// the resolver it is told of -- and the world's, where that network is
    /// its way out.
    pub(crate) resolves: bool,
    /// It goes out by several ways, each on a wire of its own, in the order
    /// their priorities say (Q-272): the first can fail, and the next take
    /// over.
    pub(crate) ways_out: bool,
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
fn ways_out<'a>(networks: &'a str, wires: &[Wire]) -> Vec<(u8, &'a str, usize)> {
    let mut out: Vec<(u8, &str, usize)> = networks
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, "consumer", .., priority] = fields[..] else {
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
    out
}

/// What the test fails of a machine whose networks file is `networks` and
/// whose world file is `world`, where it goes out by several ways, each on
/// a wire of its own, and forwards to a resolver of the world's: none
/// elsewhere.
pub(crate) fn failover(networks: &str, wires: &[Wire], world: &str) -> Option<Failover> {
    let ways = ways_out(networks, wires);
    let [(_, first, card), (_, next, theirs), ..] = ways[..] else {
        return None;
    };
    let resolver = world.lines().find_map(|line| {
        line.strip_prefix("resolver\t")
            .and_then(|address| address.parse().ok())
    })?;
    (card != theirs).then(|| Failover {
        card,
        first: first.to_owned(),
        next: next.to_owned(),
        world: resolver,
    })
}

/// What of the world the machine depends on: from its networks file, as
/// the image carries it, the wires the test gives it, its world file,
/// whether it dials and whether it joins a WLAN.
pub(crate) fn world(
    networks: &str,
    wires: &[Wire],
    beyond: &str,
    dials: bool,
    aired: bool,
) -> World {
    let on_a_wire = |name: &str| {
        wires
            .iter()
            .any(|wire| wire.carries.iter().any(|(on, _)| on == name))
    };
    let mut world = World {
        dials,
        aired,
        ..World::default()
    };
    for line in networks.lines() {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, "consumer", address, ..] = fields[..] else {
            continue;
        };
        if !on_a_wire(name) {
            continue;
        }
        world.leases |= address == "dhcp";
        world.resolves |= matches!(address, "dhcp" | "pppoe");
    }
    world.ways_out = failover(networks, wires, beyond).is_some();
    world
}

/// What a machine runs in beyond the copies of its boot image (Q-289): a
/// gibibyte.
const TO_RUN_IN: u64 = 1 << 30;

/// What QEMU's PC -- the machine `atomos test` starts -- puts below 4 GiB
/// once a machine has 3.5 GiB or more: 3 GiB, and the rest above. Below
/// 3.5 GiB it puts all of it there.
const BELOW_4_GIB: u64 = 3 << 30;

/// What a machine gets above [`BELOW_4_GIB`] besides two copies of its
/// initrd: Debian's trixie kernel, 56 MiB the EFI stub places at random on
/// 2 MiB, what the firmware keeps up there, and room to spare -- and what
/// makes every machine 3.5 GiB at least, so that the line between below and
/// above 4 GiB is always where it is at 3.5 GiB (measurement 0089).
const ABOVE_BESIDE: u64 = 512 << 20;

/// How many mebibytes an image of a UKI of `uki` bytes gets, rounded up to
/// a quarter of a gibibyte -- by where its system is.
///
/// **In its slot** (decision 0061), what the system needs (Q-289): the boot
/// image three times -- the firmware's copy, the stub's copy of its initrd,
/// the archive the kernel unpacks -- and a gibibyte to run in. The system is
/// read from its disk and takes no memory of its own.
///
/// **Carried in the UKI** (`carries`), as a machine booted over the network
/// has it (Q-404), measurement 0089: the 3 GiB QEMU's PC puts below 4 GiB,
/// where the firmware keeps the UKI it loads and the stub's copy of its
/// initrd -- of an image of under a gibibyte, the most the firmware loads --
/// and above them half a gibibyte and the UKI twice. The EFI stub places the
/// kernel at random and then needs the whole initrd in one piece, wherever
/// that is: twice the initrd above 4 GiB is a piece for it whatever the
/// kernel broke. Three times the UKI and a gibibyte put a UKI of 834 MB at
/// 3.5 GiB -- 3 below 4 GiB and half of one above -- where its initrd found
/// no piece on its second boot.
pub(crate) fn memory(uki: u64, carries: bool) -> u64 {
    let bytes = if carries {
        BELOW_4_GIB
            .saturating_add(ABOVE_BESIDE)
            .saturating_add(uki.saturating_mul(2))
    } else {
        uki.saturating_mul(3).saturating_add(TO_RUN_IN)
    };
    bytes.div_ceil(256 << 20) * 256
}

/// What a build's summary says of the [`memory`] an image of a UKI of
/// `uki` bytes needs to boot and run in (Q-289), as `config` is built: a
/// machine booted over the network carries its system in its UKI (Q-404),
/// every other has it in its slot (decision 0061).
pub(crate) fn memory_said(uki: u64, config: &atomos_config::schema::Config) -> String {
    if config.target_or_default() == atomos_config::schema::Target::NetworkBoot {
        format!(
            "{} MiB to boot and run: 3 GiB below 4 GiB for the firmware and the boot image it \
             loads, and above them half a gibibyte and the boot image twice -- room for its \
             initrd wherever the kernel lands",
            memory(uki, true)
        )
    } else {
        format!(
            "{} MiB to boot and run: the boot image three times -- the firmware's copy, the \
             initrd, the archive unpacked -- and a gibibyte to run in; the system is read \
             from its slot",
            memory(uki, false)
        )
    }
}

/// The first slot of the first bus that is free: QEMU's PC has its host
/// bridge in the first and its ISA bridge in the second.
const FIRST_SLOT: u8 = 0x02;

/// The last that is free on both machines a test starts: of thirty-two
/// devices on a bus, the last is the ISA bridge of QEMU's Q35, which a
/// machine on enrolled firmware runs on (roadmap M0.47).
const LAST_SLOT: u8 = 0x1e;

/// A hardware address as the settings write one: six lowercase hex pairs.
fn hardware(socket: &str) -> bool {
    let pairs: Vec<&str> = socket.split(':').collect();
    pairs.len() == 6
        && pairs.iter().all(|pair| {
            pair.len() == 2
                && pair
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        })
}

/// The device of a slot on the first bus, as its first function:
/// `pci-0000:00:10.0` is 0x10. Nothing for any other slot.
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
/// range and with `kind` saying whose card it is, that no card has yet.
fn fresh(taken: &mut Vec<String>, kind: u8) -> String {
    let address = (0..=u8::MAX)
        .map(|index| format!("52:54:00:{kind:02x}:00:{index:02x}"))
        .find(|address| !taken.contains(address))
        .unwrap_or_else(|| format!("52:54:00:{kind:02x}:01:00"));
    taken.push(address.clone());
    address
}

#[cfg(test)]
mod tests {
    use atomos_config::expectations::wire::Binding;

    use super::{
        Placed, World, disk_slot, for_the_prober, memory, memory_said, networks, radios, segments,
        start_slot, wires, wires_beside, world,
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
        let said = segments(
            &[
                ("router", one("guests", false)),
                ("desk", one("guests", true)),
            ],
            &mut Vec::new(),
        )
        .expect_err("refused");
        assert!(
            said.contains("guests arrives untagged on router's wire and tagged on desk's"),
            "{said}"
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
        let said =
            segments(&[("router", trunk), ("desk", other)], &mut Vec::new()).expect_err("refused");
        assert!(said.contains("two segments"), "{said}");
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
            assert!(refused.contains(why), "{refused}");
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
        let world_file = "clock\tptbtime1.ptb.de\nresolver\t9.9.9.9\nresolver\t149.112.112.112\n";
        assert!(world(networks, &wired, world_file, false, false).ways_out);
        let fibre = wired
            .iter()
            .position(|wire| wire.carries.iter().any(|(on, _)| on == "fibre"))
            .expect("fibre's wire");
        assert_eq!(
            super::failover(networks, &wired, world_file),
            Some(super::Failover {
                card: fibre,
                first: "fibre".to_owned(),
                next: "lte".to_owned(),
                world: std::net::Ipv4Addr::new(9, 9, 9, 9),
            })
        );
        // Nothing to ask the world at, and nothing failed.
        assert_eq!(
            super::failover(networks, &wired, "clock\tptbtime1.ptb.de\n"),
            None
        );
        // One way out has no next.
        let one = "fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t-\n";
        assert!(!world(one, &wired, world_file, false, false).ways_out);
        assert_eq!(super::failover(one, &wired, world_file), None);
        // Two ways out on one socket go down together: neither is the next.
        let trunk = wires(&[
            bound("fibre", Some("52:54:00:00:41:01"), false),
            bound("lte", Some("52:54:00:00:41:01"), true),
        ])
        .expect("one trunk");
        let tagged = "fibre\tconsumer\tdhcp\t-\texposed\t-\t52:54:00:00:41:01\tuntagged\t-\t1\n\
                      lte\tconsumer\tdhcp\t42\toutbound\t-\t52:54:00:00:41:01\ttagged\t-\t2\n";
        assert_eq!(super::failover(tagged, &trunk, world_file), None);
        assert!(!world(tagged, &trunk, world_file, false, false).ways_out);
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
            World {
                dials: false,
                aired: false,
                leases: true,
                resolves: true,
                ways_out: false
            }
        );
        let dialling = "uplink\tconsumer\tpppoe\t-\texposed\t-\tpci-0000:00:10.0\tuntagged\t-\t-\n";
        assert_eq!(
            world(dialling, &wired, "", true, true),
            World {
                dials: true,
                aired: true,
                leases: false,
                resolves: true,
                ways_out: false
            }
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
            World::default()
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
        assert!(
            refused(&[bound("lan", None, false)])
                .starts_with("the network lan is bound to no socket")
        );
        for socket in [
            "pci-0000:03:00.0",
            "pci-0000:00:10.1",
            "pci-0001:00:10.0",
            "pci-0000:00:01.0",
            // Q35's ISA bridge, where a machine on enrolled firmware has it.
            "pci-0000:00:1f.0",
            "pci-0000:00:1g.0",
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
    fn the_disk_goes_in_the_first_slot_no_card_is_bound_to() {
        let wired = wires(&[
            bound("a", Some("pci-0000:00:02.0"), false),
            bound("b", Some("pci-0000:00:03.0"), false),
        ])
        .expect("wired");
        assert_eq!(disk_slot(&wired), Ok(0x04));
        assert_eq!(disk_slot(&[]), Ok(0x02));
    }

    #[test]
    fn the_disk_a_test_starts_from_goes_after_the_image_s_own() {
        // The kernel names disks in the order of their slots: the image's own
        // is first, and `vda`, as it is when it is alone.
        assert_eq!(start_slot(&[], 0x02), Ok(0x1e));
        let wired = wires(&[
            bound("a", Some("pci-0000:00:1e.0"), false),
            bound("b", Some("pci-0000:00:1d.0"), false),
        ])
        .expect("wired");
        assert_eq!(start_slot(&wired, 0x02), Ok(0x1c));
        assert!(start_slot(&wired, 0x1c).is_err());
    }

    /// A machine named `gw`, and `rest`.
    fn built_as(rest: &str) -> atomos_config::schema::Config {
        atomos_config::read("gw.yaml", &format!("name: gw\n{rest}")).expect("a configuration")
    }

    #[test]
    fn a_build_says_the_memory_its_image_boots_and_runs_in() {
        assert_eq!(
            memory_said(286_882_304, &built_as("target: network_boot\n")),
            "4352 MiB to boot and run: 3 GiB below 4 GiB for the firmware and the boot image it \
             loads, and above them half a gibibyte and the boot image twice -- room for its \
             initrd wherever the kernel lands"
        );
        assert_eq!(
            memory_said(40_100_000, &built_as("target: vm\n")),
            "1280 MiB to boot and run: the boot image three times -- the firmware's copy, the \
             initrd, the archive unpacked -- and a gibibyte to run in; the system is read from \
             its slot"
        );
    }

    #[test]
    fn an_image_whose_system_is_in_its_slot_gets_its_uki_three_times_and_a_gibibyte() {
        // Decision 0061: the system is read from its disk, and the UKI is a
        // kernel, a small initramfs and a command line.
        assert_eq!(memory(0, false), 1024, "a gibibyte, a quarter already");
        assert_eq!(memory(1, false), 1280, "anything at all is another quarter");
        assert_eq!(
            memory(40_100_000, false),
            1280,
            "a UKI as measured: 40.1 MB"
        );
        assert_eq!(memory(150_000_000, false), 1536, "at the plausible worst");
        assert_eq!(
            memory(u64::MAX, false),
            1 << 44,
            "saturated, never wrapped round"
        );
    }

    #[test]
    fn an_image_that_carries_its_system_gets_3_5_gib_and_twice_its_size_in_quarters() {
        assert_eq!(memory(0, true), 3584, "3.5 GiB, a quarter already");
        assert_eq!(memory(1, true), 3840, "anything at all is another quarter");
        assert_eq!(
            memory(286_882_304, true),
            4352,
            "the gateway's: 547 MiB and 3584"
        );
        assert_eq!(
            memory(569_000_000, true),
            4864,
            "the UKI that twice did not boot in 2816"
        );
        // The laptop's. Three times it and a gibibyte was 3584 MiB, where
        // QEMU's PC puts 3 GiB below 4 GiB and half of one above: too
        // little above for its initrd of 785 MB once the kernel had broken
        // the piece below, on three boots of five.
        assert_eq!(memory(834_000_000, true), 5376);
        assert_eq!(
            memory(u64::MAX, true),
            1 << 44,
            "saturated, never wrapped round"
        );
    }

    #[test]
    fn above_4_gib_an_image_has_room_for_its_initrd_twice_and_the_kernel() {
        // On QEMU's PC 3 GiB lie below 4 GiB from 3.5 GiB on, and the rest
        // above. Whatever the UKI, up to the gibibyte the firmware loads, a
        // machine is 3.5 GiB at least -- the line where it always is -- and
        // above it is room for the initrd twice, each less than the UKI, and
        // Debian's kernel, 56 MiB on 2 MiB.
        let kernel = 58 << 20;
        for uki in (0..=1 << 30).step_by(7 << 20) {
            let total = memory(uki, true) << 20;
            assert!(total >= 3584 << 20, "{uki}: {total}");
            assert!(total - (3 << 30) >= 2 * uki + kernel, "{uki}: {total}");
        }
    }
}
