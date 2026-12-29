// SPDX-License-Identifier: Apache-2.0

//! `dhcp-restarted <interface> <taking down> <bringing up> <stopping>
//! <starting> <beside> <address> <stopping beside> <starting beside>`
//! (docs/boot/testd.md, decision 0086, keavlan): a VLAN's Kea serves its own
//! interface, and no other network's Kea takes it, in the state in which Kea
//! 2.6.3 took the gateway's `voice` VLAN -- a state the claim makes.
//!
//! Every network's Kea holds packet sockets on its own network's interface
//! alone. Then the state is made, the port of the network beside held by
//! the daemon throughout:
//!
//! 1. The Kea of the network beside is stopped and its DHCP port at its
//!    address held; the VLAN is taken down by NetworkManager, and within
//!    [`WAITED`] its interface is gone.
//! 2. The Kea beside is started again, and within [`WAITED`] its journal
//!    says it could not open a socket ([`TRIED`]): it looked for its
//!    interfaces without the VLAN, and tries again (Kea 2.6.3, told to) or
//!    ends (each Kea of atomos's, whose unit starts it again).
//! 3. The VLAN is brought up again -- an interface made after that Kea
//!    looked, which Kea 2.6.3's next try opens as its own (its interfaces
//!    are known by their index; one of a name it knows from before is
//!    not taken in) -- and within [`WAITED`] its own Kea, started by its
//!    appearing, runs on it in a start of its own.
//! 4. That Kea is stopped, and for [`STOPPED`], longer than a Kea waits
//!    between tries, no Kea holds a socket on the interface.
//!
//! Then both are put back, whether it held or not: the port let go, the
//! VLAN brought up where it was left down, the Kea beside stopped and
//! started again -- one that took the interface lets it go --, the VLAN's
//! started again; within [`Pace::patience`] each holds its socket on its
//! own interface alone in a start of its own, and every other network's
//! ran on in the start it ran in.
//!
//! The network beside goes without DHCP from its Kea's stop until it holds
//! its port again: the port is held for at most three times [`WAITED`] and
//! [`STOPPED`] beside the scripts' own time -- about seven seconds as
//! measured (measurement 0352) -- and let go before anything else is put
//! back. The VLAN goes without from its taking down to its Kea's start.
//! Once a machine.

use std::collections::BTreeMap;
use std::time::Duration;

use super::held::throughout;
use super::units::{Kea, PACE, Pace, Units, answered, undisturbed, within};
use crate::answer::Answer;

/// How long the VLAN's Kea stays stopped: longer than the five seconds a
/// Kea waits, unless told otherwise, between tries at a socket it could not
/// open (`service-sockets-retry-wait-time`), so that one that tries again
/// meets the port free at least once.
const STOPPED: Duration = Duration::from_secs(6);
const _: () = assert!(STOPPED.as_secs() > 5);

/// How long each step of the state's making may take while the port beside
/// is held: NetworkManager takes a VLAN down and up in about half a second
/// (`ingress:vlan_remade/<network>`), its unit starts the program and Kea
/// in a few more, and a Kea tries its sockets within a second of its start.
const WAITED: Duration = Duration::from_secs(20);

/// What Kea logs, by its message's identifier, of a socket it could not
/// open -- once it has looked for its interfaces.
const TRIED: &str = "DHCPSRV_OPEN_SOCKET_FAIL";

/// `dhcp-restarted` asked of a VLAN's `interface`: `asked`, the claim,
/// holds the scripts that take it down, bring it up, stop its Kea and start
/// it again, and the network beside, its address and the scripts that stop
/// its Kea and start it again.
pub(crate) fn about(asked: &Claimed<'_>, units: &mut dyn Units) -> Answer {
    let Claimed {
        interface,
        taking_down,
        bringing_up,
        stopping,
        starting,
        beside,
    } = *asked;
    answered(restarted(
        interface,
        &Scripts {
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside: Beside {
                network: &beside.network,
                address: &beside.address,
                stopping: &beside.stopping,
                starting: &beside.starting,
            },
        },
        units,
        &Pace {
            held: STOPPED,
            ..PACE
        },
    ))
}

/// A `dhcp-restarted` claim's fields, as [`atomos_test_world::claim::Check::DhcpRestarted`]
/// holds them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Claimed<'a> {
    /// The VLAN's interface.
    pub(crate) interface: &'a str,
    /// What takes it down.
    pub(crate) taking_down: &'a str,
    /// What brings it up again.
    pub(crate) bringing_up: &'a str,
    /// What stops its Kea.
    pub(crate) stopping: &'a str,
    /// What starts it again.
    pub(crate) starting: &'a str,
    /// The network beside.
    pub(crate) beside: &'a atomos_test_world::claim::Beside,
}

/// What the claim hands: the VLAN's scripts, and the network beside.
#[derive(Debug, Clone, Copy)]
struct Scripts<'a> {
    /// What takes the VLAN down.
    taking_down: &'a str,
    /// What brings it up again.
    bringing_up: &'a str,
    /// What stops its Kea.
    stopping: &'a str,
    /// What starts it again.
    starting: &'a str,
    /// The network whose Kea is kept trying its sockets.
    beside: Beside<'a>,
}

/// The network beside, as the claim hands it.
#[derive(Debug, Clone, Copy)]
struct Beside<'a> {
    /// The network, and its interface.
    network: &'a str,
    /// The machine's own address there, whose DHCP port is held.
    address: &'a str,
    /// What stops its Kea.
    stopping: &'a str,
    /// What starts it again.
    starting: &'a str,
}

/// How far the state was made: what putting back has to undo.
#[derive(Debug, Default)]
struct Made {
    /// The VLAN taken down and not brought up again.
    down: bool,
    /// The start of the VLAN's Kea it stopped, where it did.
    stopped: Option<String>,
}

/// The state made, the port beside held throughout and let go, and both
/// put back; each Kea on its own interface alone before and after -- and,
/// where it held, what was observed.
fn restarted(
    interface: &str,
    scripts: &Scripts<'_>,
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<String, String> {
    let beside = scripts.beside.network;
    let (before, indices) = settled(units, pace, &[interface, beside], |_| None)
        .map_err(|why| format!("before the Kea of {beside} is kept trying: {why}"))?;
    let (Some(first), Some(index)) = (before.get(interface), indices.get(interface)) else {
        return Err(format!(
            "the Kea of {interface} does not run before its VLAN is made again"
        ));
    };
    if !before.contains_key(beside) {
        return Err(format!(
            "the Kea of {beside} does not run before it is kept trying"
        ));
    }
    if let Err(why) = units.run(scripts.beside.stopping) {
        let _ = units.run(scripts.beside.starting);
        return Err(format!("the Kea of {beside} was not stopped: {why}"));
    }
    let held = match units.hold(scripts.beside.address) {
        Ok(held) => held,
        Err(why) => {
            let _ = units.run(scripts.beside.starting);
            return Err(format!("the port of {beside} was not held: {why}"));
        }
    };
    let mut made = Made::default();
    let watched = make(
        interface,
        (*index, first),
        scripts,
        (units, &mut made),
        pace,
    );
    units.release(held);
    let put = put_back(interface, scripts, (&before, &made), units, pace);
    // Both said where both failed: a Kea that took the interface can leave
    // the network unserved once its own is started again.
    watched
        .map_err(|why| match put.as_ref().err() {
            Some(then) => format!("{why}; and then {then}"),
            None => why,
        })
        .and(put)
        .map(|()| {
            format!(
                "{interface} made again with the port of {beside} held throughout and let go, \
                 the Kea of each on its own interface alone before and after"
            )
        })
}

/// The state made with the port beside held, `made` kept up with it: the
/// VLAN taken down; the Kea beside started, and its try at its sockets
/// logged; the VLAN brought up, its own Kea running on it in a start other
/// than `first`'s; that Kea stopped, and nobody's socket on the interface
/// for `pace.held`.
fn make(
    interface: &str,
    (index, first): (u32, &Kea),
    scripts: &Scripts<'_>,
    (units, made): (&mut dyn Units, &mut Made),
    pace: &Pace,
) -> Result<(), String> {
    let beside = scripts.beside.network;
    let waited = Pace {
        patience: pace.patience.min(WAITED),
        ..*pace
    };
    units
        .run(scripts.taking_down)
        .map_err(|why| format!("{interface} was not taken down: {why}"))?;
    made.down = true;
    within(&waited, || {
        Ok(units.index(interface).is_none().then_some(()))
    })
    .map_err(|why| format!("{interface} was not gone once taken down: {why}"))?;
    let cursor = units
        .cursor()
        .map_err(|why| format!("the journal was not read: {why}"))?;
    units
        .run(scripts.beside.starting)
        .map_err(|why| format!("the Kea of {beside} was not started with its port held: {why}"))?;
    within(&waited, || {
        Ok(units.logged(beside, &cursor, TRIED)?.then_some(()))
    })
    .map_err(|why| {
        format!("the Kea of {beside} did not try its sockets with its port held: {why}")
    })?;
    units
        .run(scripts.bringing_up)
        .map_err(|why| format!("{interface} was not brought up again: {why}"))?;
    made.down = false;
    let (index, invocation) = within(&waited, || {
        let Some(now) = units.index(interface).filter(|now| *now != index) else {
            return Ok(None);
        };
        Ok(units
            .keas()?
            .remove(interface)
            .filter(|kea| kea.invocation != first.invocation)
            .map(|kea| (now, kea.invocation)))
    })
    .map_err(|why| format!("{interface} was not brought up again with its Kea on it: {why}"))?;
    units
        .run(scripts.stopping)
        .map_err(|why| format!("the Kea of {interface} was not stopped: {why}"))?;
    made.stopped = Some(invocation);
    throughout(pace, || {
        let now = units.keas()?;
        if now.contains_key(interface) {
            return Ok(Some(format!(
                "the Kea of {interface} runs while it is to be stopped: its port is never free"
            )));
        }
        Ok(now
            .into_iter()
            .find(|(_, kea)| kea.sockets.contains(&index))
            .map(|(network, _)| {
                format!(
                    "the Kea of {network} holds a packet socket on {interface} while the Kea of \
                     {interface} is stopped: it takes the interface as its own"
                )
            }))
    })
}

/// Both put back, as far as `made` says the state was made: the VLAN
/// brought up where it was left down, the Kea beside stopped and started
/// again, the VLAN's started; within `pace.patience` each holds its socket
/// on its own interface alone in a start of its own -- the VLAN's in
/// another than the one stopped, where it was, the one beside in another
/// than `before`'s -- and every other network's of `before` ran on
/// undisturbed.
fn put_back(
    interface: &str,
    scripts: &Scripts<'_>,
    (before, made): (&BTreeMap<String, Kea>, &Made),
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<(), String> {
    let beside = scripts.beside.network;
    let up = if made.down {
        units.run(scripts.bringing_up)
    } else {
        Ok(())
    };
    let again = units
        .run(scripts.beside.stopping)
        .and_then(|()| units.run(scripts.beside.starting));
    let started = units.run(scripts.starting);
    up.map_err(|why| format!("{interface} was not brought up again: {why}"))?;
    again.map_err(|why| format!("the Kea of {beside} was not started again: {why}"))?;
    started.map_err(|why| format!("the Kea of {interface} was not started again: {why}"))?;
    let earlier = before.get(beside).map(|kea| kea.invocation.as_str());
    settled(units, pace, &[interface, beside], |now| {
        let anew = |network: &str, old: Option<&str>| match now.get(network) {
            Some(kea) if Some(kea.invocation.as_str()) != old => None,
            Some(_) => Some(format!(
                "the Kea of {network} runs on in the start it ran in before"
            )),
            None => Some(format!("the Kea of {network} does not run")),
        };
        anew(interface, made.stopped.as_deref()).or_else(|| anew(beside, earlier))
    })
    .map_err(|why| format!("once both are put back: {why}"))?;
    undisturbed(units, before, &[interface, beside])
}

/// Each network's Kea, and the index of each one's interface and of each
/// network the claim names, as [`settled`] found them.
type Settled = (BTreeMap<String, Kea>, BTreeMap<String, u32>);

/// Each network's Kea, and each one's interface's index, once every one
/// holds packet sockets on its own network's interface and on no other, and
/// `unready` finds nothing left to wait for: waited for within
/// `pace.patience` where a Kea holds no socket yet -- one its unit started
/// again has not opened it yet -- or `unready` says why not yet; at once
/// where a Kea holds another's, named where it is one of `named`'s, the
/// claim's networks, whether its own Kea runs or not.
///
/// # Errors
///
/// What was waited for in vain, a Kea on another's interface, or why the
/// Keas were not seen.
fn settled(
    units: &mut dyn Units,
    pace: &Pace,
    named: &[&str],
    unready: impl Fn(&BTreeMap<String, Kea>) -> Option<String>,
) -> Result<Settled, String> {
    let mut waiting = None;
    within(pace, || {
        let keas = units.keas()?;
        let indices = indices(units, &keas, named)?;
        waiting = apart(&keas, &indices)?.or_else(|| unready(&keas));
        Ok(waiting.is_none().then_some((keas, indices)))
    })
    .map_err(|why| match waiting {
        Some(waited) => format!("{waited}: {why}"),
        None => why,
    })
}

/// The index of each network's interface of `keas`, and of each of
/// `named` that is there and whose Kea does not run: an interface that
/// another's Kea holds is named by it, its own Kea run or not.
///
/// # Errors
///
/// The first network of `keas` whose interface is not there.
fn indices(
    units: &mut dyn Units,
    keas: &BTreeMap<String, Kea>,
    named: &[&str],
) -> Result<BTreeMap<String, u32>, String> {
    let mut indices = keas
        .keys()
        .map(|network| {
            units
                .index(network)
                .map(|index| (network.clone(), index))
                .ok_or_else(|| format!("the Kea of {network} runs, and {network} is not there"))
        })
        .collect::<Result<BTreeMap<_, _>, _>>()?;
    for network in named.iter().filter(|network| !keas.contains_key(**network)) {
        if let Some(index) = units.index(network) {
            indices.insert((*network).to_owned(), index);
        }
    }
    Ok(indices)
}

/// Whether every Kea of `keas` holds packet sockets on its own network's
/// interface, of `indices`, and on no other: none where so, else the first
/// that holds none on its own yet.
///
/// # Errors
///
/// The first Kea that holds a socket on another interface.
fn apart(
    keas: &BTreeMap<String, Kea>,
    indices: &BTreeMap<String, u32>,
) -> Result<Option<String>, String> {
    for (network, kea) in keas {
        let own = indices[network];
        if let Some(other) = kea.sockets.iter().find(|socket| **socket != own) {
            let named = indices
                .iter()
                .find(|(_, index)| *index == other)
                .map_or_else(
                    || format!("the interface of index {other}"),
                    |(name, _)| name.clone(),
                );
            return Err(format!(
                "the Kea of {network} holds a packet socket on {named}, which is not its \
                 network's"
            ));
        }
    }
    Ok(keas
        .iter()
        .find(|(network, kea)| !kea.sockets.contains(&indices[*network]))
        .map(|(network, _)| format!("the Kea of {network} holds no packet socket on {network}")))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Beside, Scripts, TRIED, about, restarted};
    use crate::answer::Answer;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, WATCHING, kea};
    use crate::ingress::units::{Kea, Pace};

    /// The scripts the claim hands, as the stand-in knows them: `guests`
    /// the VLAN, `lan` beside it at 192.168.10.1.
    const SCRIPTS: Scripts<'static> = Scripts {
        taking_down: "down guests",
        bringing_up: "up guests",
        stopping: "stop guests",
        starting: "start guests",
        beside: Beside {
            network: "lan",
            address: "192.168.10.1",
            stopping: "stop lan",
            starting: "start lan",
        },
    };

    /// What the claim runs, in order, when it gets through.
    const THROUGH: [&str; 10] = [
        "stop lan",
        "hold 192.168.10.1",
        "down guests",
        "start lan",
        "up guests",
        "stop guests",
        "release",
        "stop lan",
        "start lan",
        "start guests",
    ];

    /// What it runs when the state is made as far as `ran`, `ran` among
    /// it: the port let go, the VLAN brought up where `down`, and both put
    /// back.
    fn put_back_after(ran: &[&str], down: bool) -> Vec<String> {
        let up: &[&str] = if down { &["up guests"] } else { &[] };
        ["stop lan", "hold 192.168.10.1"]
            .iter()
            .chain(ran)
            .chain(&["release"])
            .chain(up)
            .chain(&["stop lan", "start lan", "start guests"])
            .map(|step| (*step).to_owned())
            .collect()
    }

    /// A machine where `guests` is interface 5 for `before` looks, then
    /// gone, then 9 -- taken down and brought up again -- and `lan`
    /// interface 3, whose Keas are `looks`.
    fn machine(before: usize, looks: Vec<Result<BTreeMap<String, Kea>, String>>) -> Machine {
        indexed(
            std::iter::repeat_n(Some(5), before)
                .chain([None, Some(9)])
                .collect(),
            looks,
        )
    }

    /// A machine where `guests` has the indices `guests`, a look at a
    /// time, and `lan` interface 3, whose Keas are `looks`.
    fn indexed(
        guests: Vec<Option<u32>>,
        looks: Vec<Result<BTreeMap<String, Kea>, String>>,
    ) -> Machine {
        Machine {
            indices: BTreeMap::from([
                ("guests".to_owned(), Looks::of(guests)),
                ("lan".to_owned(), Looks::of([Some(3)])),
            ]),
            keas: Looks(looks.into()),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine, pace: &Pace) -> String {
        match restarted("guests", &SCRIPTS, machine, pace) {
            Ok(_) => "restarted".to_owned(),
            Err(why) => why,
        }
    }

    /// The Keas of a look: `lan` and `guests`, each in its start.
    fn both(lan: Option<Kea>, guests: Option<Kea>) -> BTreeMap<String, Kea> {
        lan.map(|kea| ("lan".to_owned(), kea))
            .into_iter()
            .chain(guests.map(|kea| ("guests".to_owned(), kea)))
            .collect()
    }

    /// Before: the Kea of `lan` on its own interface, and of `guests` on
    /// its own.
    fn before() -> BTreeMap<String, Kea> {
        both(Some(kea("l", 1, &[3])), Some(kea("a", 1, &[5])))
    }

    /// Brought up: the VLAN's Kea in a start of its own on its new
    /// interface, the Kea of `lan` unable to open its port.
    fn up() -> BTreeMap<String, Kea> {
        both(Some(kea("m", 2, &[])), Some(kea("b", 2, &[9])))
    }

    /// Stopped: the VLAN's Kea gone, nobody on its interface.
    fn stopped() -> BTreeMap<String, Kea> {
        both(Some(kea("m", 2, &[])), None)
    }

    /// Put back: each Kea in a new start on its own interface.
    fn put_back() -> BTreeMap<String, Kea> {
        both(Some(kea("n", 3, &[3])), Some(kea("c", 3, &[9])))
    }

    #[test]
    fn a_vlan_s_kea_stopped_beside_one_kept_trying_with_nobody_on_it_holds() {
        let mut units = machine(
            2,
            vec![
                // Before: the Kea of lan still opening its socket, waited for.
                Ok(both(Some(kea("l", 1, &[])), Some(kea("a", 1, &[5])))),
                Ok(before()),
                Ok(up()),
                Ok(stopped()),
                // Put back: not yet on it, then on it.
                Ok(both(Some(kea("n", 3, &[3])), Some(kea("c", 3, &[])))),
                Ok(put_back()),
            ],
        );
        // The Kea beside has not tried its sockets at the first look.
        units.logs = Looks::of([Ok(false), Ok(true)]);
        assert_eq!(asked(&mut units, &PATIENT), "restarted");
        assert_eq!(units.asked, THROUGH);
        assert_eq!(
            units.looked,
            [format!("lan: {TRIED}"), format!("lan: {TRIED}")]
        );
    }

    #[test]
    fn the_kea_kept_trying_taking_the_vlan_while_its_own_is_stopped_fails() {
        // Kea 2.6.3: the Kea of lan, trying its sockets, opens the VLAN made
        // since it looked at the watch's second look.
        let taking = |put: BTreeMap<String, Kea>| {
            let mut units = machine(
                1,
                vec![
                    Ok(before()),
                    Ok(up()),
                    Ok(stopped()),
                    Ok(both(Some(kea("m", 2, &[9])), None)),
                    Ok(put),
                ],
            );
            let said = asked(&mut units, &WATCHING);
            assert_eq!(units.asked, THROUGH);
            said
        };
        let took = "the Kea of lan holds a packet socket on guests while the Kea of guests is \
                    stopped: it takes the interface as its own";
        assert_eq!(taking(put_back()), took);
        // Not let go once put back: both said.
        assert_eq!(
            taking(both(Some(kea("n", 3, &[3, 9])), Some(kea("c", 3, &[])))),
            format!(
                "{took}; and then once both are put back: the Kea of lan holds a packet socket \
                 on guests, which is not its network's"
            )
        );
    }

    #[test]
    fn the_vlan_s_kea_running_through_its_stop_or_the_keas_unseen_meanwhile_fails() {
        let watched = |look: Result<BTreeMap<String, Kea>, String>| {
            let mut units = machine(1, vec![Ok(before()), Ok(up()), look, Ok(put_back())]);
            let said = asked(&mut units, &AT_ONCE);
            assert_eq!(units.asked, THROUGH);
            said
        };
        assert_eq!(
            watched(Ok(up())),
            "the Kea of guests runs while it is to be stopped: its port is never free"
        );
        assert_eq!(watched(Err("no manager".to_owned())), "no manager");
    }

    #[test]
    fn a_vlan_not_gone_or_not_back_with_its_kea_on_it_fails_and_is_put_back() {
        // Never gone: brought up again as it is put back.
        let mut stays = indexed(
            vec![Some(5)],
            vec![
                Ok(before()),
                Ok(both(Some(kea("n", 3, &[3])), Some(kea("a", 1, &[5])))),
            ],
        );
        assert_eq!(
            asked(&mut stays, &AT_ONCE),
            "guests was not gone once taken down: not within 0 s"
        );
        assert_eq!(stays.asked, put_back_after(&["down guests"], true));
        // Brought up: not there yet, there in the start of its Kea before, or
        // its Keas unseen.
        let back = |guests: Vec<Option<u32>>, looks: Vec<Result<BTreeMap<String, Kea>, String>>| {
            let mut units = indexed(guests, looks);
            let said = asked(&mut units, &AT_ONCE);
            assert_eq!(
                units.asked,
                put_back_after(&["down guests", "start lan", "up guests"], false)
            );
            said
        };
        let unback = "guests was not brought up again with its Kea on it";
        assert_eq!(
            back(
                vec![Some(5), None, None, Some(9)],
                vec![Ok(before()), Ok(put_back())]
            ),
            format!("{unback}: not within 0 s")
        );
        assert_eq!(
            back(
                vec![Some(5), None, Some(9)],
                vec![
                    Ok(before()),
                    Ok(both(Some(kea("m", 2, &[])), Some(kea("a", 1, &[9])))),
                    Ok(put_back()),
                ]
            ),
            format!("{unback}: not within 0 s")
        );
        assert_eq!(
            back(
                vec![Some(5), None, Some(9)],
                vec![Ok(before()), Err("no manager".to_owned()), Ok(put_back())]
            ),
            format!("{unback}: no manager")
        );
    }

    #[test]
    fn the_kea_beside_not_trying_its_sockets_or_its_journal_unread_fails_and_is_put_back() {
        let unlogged = |logs: Looks<Result<bool, String>>, refusing: Option<&'static str>| {
            let mut units = machine(1, vec![Ok(before()), Ok(put_back())]);
            units.logs = logs;
            units.refusing = refusing;
            asked(&mut units, &AT_ONCE)
        };
        assert_eq!(
            unlogged(Looks::of([Ok(false)]), None),
            "the Kea of lan did not try its sockets with its port held: not within 0 s"
        );
        assert_eq!(
            unlogged(Looks::of([Err("no journal".to_owned())]), None),
            "the Kea of lan did not try its sockets with its port held: no journal"
        );
        assert_eq!(
            unlogged(Looks::default(), Some("cursor")),
            "the journal was not read: no journal"
        );
        let mut tried = machine(1, vec![Ok(before()), Ok(put_back())]);
        tried.logs = Looks::of([Ok(false)]);
        let _ = asked(&mut tried, &AT_ONCE);
        assert_eq!(
            tried.asked,
            put_back_after(&["down guests", "start lan"], true)
        );
    }

    #[test]
    fn a_script_refused_while_the_state_is_made_fails_and_both_are_put_back() {
        let refusing = |script: &'static str,
                        ran: (&[&str], bool),
                        guests: Vec<Option<u32>>,
                        looks: Vec<BTreeMap<String, Kea>>| {
            let mut units = indexed(guests, looks.into_iter().map(Ok).collect());
            units.refusing = Some(script);
            let said = asked(&mut units, &AT_ONCE);
            assert_eq!(units.asked, put_back_after(ran.0, ran.1));
            said
        };
        // Never stopped, the VLAN's Kea in the start it ran in is put back.
        let kept = both(Some(kea("n", 3, &[3])), Some(kea("a", 1, &[5])));
        assert_eq!(
            refusing(
                "down guests",
                (&["down guests"], false),
                vec![Some(5)],
                vec![before(), kept]
            ),
            "guests was not taken down: down guests refused"
        );
        assert_eq!(
            refusing(
                "start lan",
                (&["down guests", "start lan"], true),
                vec![Some(5), None, Some(9)],
                vec![before(), put_back()]
            ),
            "the Kea of lan was not started with its port held: start lan refused; and then the \
             Kea of lan was not started again: start lan refused"
        );
        assert_eq!(
            refusing(
                "up guests",
                (&["down guests", "start lan", "up guests"], true),
                vec![Some(5), None, Some(9)],
                vec![before(), put_back()]
            ),
            "guests was not brought up again: up guests refused; and then guests was not brought \
             up again: up guests refused"
        );
        assert_eq!(
            refusing(
                "stop guests",
                (
                    &["down guests", "start lan", "up guests", "stop guests"],
                    false
                ),
                vec![Some(5), None, Some(9)],
                vec![
                    before(),
                    up(),
                    both(Some(kea("n", 3, &[3])), Some(kea("b", 2, &[9]))),
                ]
            ),
            "the Kea of guests was not stopped: stop guests refused"
        );
    }

    #[test]
    fn the_kea_beside_not_stopped_or_its_port_not_held_makes_nothing() {
        let mut unstopped = machine(1, vec![Ok(before())]);
        unstopped.refusing = Some("stop lan");
        assert_eq!(
            asked(&mut unstopped, &AT_ONCE),
            "the Kea of lan was not stopped: stop lan refused"
        );
        assert_eq!(unstopped.asked, ["stop lan", "start lan"]);
        let mut unheld = machine(1, vec![Ok(before())]);
        unheld.refusing = Some("hold 192.168.10.1");
        assert_eq!(
            asked(&mut unheld, &AT_ONCE),
            "the port of lan was not held: hold 192.168.10.1 refused"
        );
        assert_eq!(unheld.asked, ["stop lan", "hold 192.168.10.1", "start lan"]);
    }

    #[test]
    fn both_not_put_back_each_in_a_start_of_its_own_fails() {
        let put = |look: BTreeMap<String, Kea>| {
            let mut units = machine(1, vec![Ok(before()), Ok(up()), Ok(stopped()), Ok(look)]);
            asked(&mut units, &AT_ONCE)
        };
        assert_eq!(
            put(both(Some(kea("n", 3, &[3])), None)),
            "once both are put back: the Kea of guests does not run: not within 0 s"
        );
        assert_eq!(
            put(both(Some(kea("n", 3, &[3])), Some(kea("b", 2, &[9])))),
            "once both are put back: the Kea of guests runs on in the start it ran in before: \
             not within 0 s"
        );
        assert_eq!(
            put(both(Some(kea("l", 1, &[3])), Some(kea("c", 3, &[9])))),
            "once both are put back: the Kea of lan runs on in the start it ran in before: not \
             within 0 s"
        );
        assert_eq!(
            put(both(None, Some(kea("c", 3, &[9])))),
            "once both are put back: the Kea of lan does not run: not within 0 s"
        );
        let mut unstarted = machine(1, vec![Ok(before()), Ok(up()), Ok(stopped())]);
        unstarted.refusing = Some("start guests");
        assert_eq!(
            asked(&mut unstarted, &AT_ONCE),
            "the Kea of guests was not started again: start guests refused"
        );
        assert_eq!(unstarted.asked, THROUGH);
    }

    #[test]
    fn another_network_s_kea_disturbed_by_it_fails() {
        let third = |base: BTreeMap<String, Kea>, dmz: &str| {
            let mut keas = base;
            keas.insert("dmz".to_owned(), kea(dmz, 1, &[7]));
            keas
        };
        let mut units = machine(
            1,
            vec![
                Ok(third(before(), "d")),
                Ok(up()),
                Ok(stopped()),
                Ok(third(put_back(), "e")),
            ],
        );
        units.indices.insert("dmz".to_owned(), Looks::of([Some(7)]));
        assert_eq!(
            asked(&mut units, &AT_ONCE),
            "the Kea of dmz was started again: another network's stopped it"
        );
    }

    #[test]
    fn a_kea_not_on_its_own_interface_alone_before_or_either_not_running_makes_nothing() {
        let first = |look: Result<BTreeMap<String, Kea>, String>| {
            let mut units = machine(1, vec![look]);
            let said = asked(&mut units, &AT_ONCE);
            assert_eq!(units.asked, [] as [String; 0]);
            said
        };
        assert_eq!(
            first(Ok(both(
                Some(kea("l", 1, &[3, 11])),
                Some(kea("a", 1, &[5]))
            ))),
            "before the Kea of lan is kept trying: the Kea of lan holds a packet socket on the \
             interface of index 11, which is not its network's"
        );
        assert_eq!(
            first(Ok(both(
                Some(kea("l", 1, &[3, 5])),
                Some(kea("a", 1, &[5]))
            ))),
            "before the Kea of lan is kept trying: the Kea of lan holds a packet socket on \
             guests, which is not its network's"
        );
        // Named whether its own Kea runs or not: the VLAN taken, its Kea
        // unable to run.
        assert_eq!(
            first(Ok(both(Some(kea("l", 1, &[3, 5])), None))),
            "before the Kea of lan is kept trying: the Kea of lan holds a packet socket on \
             guests, which is not its network's"
        );
        assert_eq!(
            first(Ok(both(Some(kea("l", 1, &[])), Some(kea("a", 1, &[5]))))),
            "before the Kea of lan is kept trying: the Kea of lan holds no packet socket on lan: \
             not within 0 s"
        );
        assert_eq!(
            first(Err("no manager".to_owned())),
            "before the Kea of lan is kept trying: no manager"
        );
        assert_eq!(
            first(Ok(both(Some(kea("l", 1, &[3])), None))),
            "the Kea of guests does not run before its VLAN is made again"
        );
        assert_eq!(
            first(Ok(both(None, Some(kea("a", 1, &[5]))))),
            "the Kea of lan does not run before it is kept trying"
        );
        // A VLAN neither there nor served is named by nobody.
        let mut absent = machine(1, vec![Ok(both(Some(kea("l", 1, &[3])), None))]);
        absent.indices.remove("guests");
        assert_eq!(
            asked(&mut absent, &AT_ONCE),
            "the Kea of guests does not run before its VLAN is made again"
        );
        assert_eq!(absent.asked, [] as [String; 0]);
        let mut gone = machine(1, vec![Ok(before())]);
        gone.indices.remove("lan");
        assert_eq!(
            asked(&mut gone, &AT_ONCE),
            "before the Kea of lan is kept trying: the Kea of lan runs, and lan is not there"
        );
    }

    #[test]
    fn asked_with_other_fields_it_is_no_claim_of_this_kind() {
        // A line short of its scripts is no claim: the reader refuses it.
        assert!(crate::tests::read("a:b", "dhcp-restarted", &["guests"]).is_err());
        let mut refused = machine(1, vec![Ok(before())]);
        refused.refusing = Some("stop lan");
        let claim = crate::tests::claimed(
            "a:b",
            "dhcp-restarted",
            &[
                "guests",
                "down guests",
                "up guests",
                "stop guests",
                "start guests",
                "lan",
                "192.168.10.1",
                "stop lan",
                "start lan",
            ],
        );
        let atomos_test_world::claim::Check::DhcpRestarted {
            interface,
            taking_down,
            bringing_up,
            stopping,
            starting,
            beside,
        } = &claim.check
        else {
            panic!("a dhcp-restarted claim");
        };
        assert_eq!(
            about(
                &super::Claimed {
                    interface,
                    taking_down,
                    bringing_up,
                    stopping,
                    starting,
                    beside,
                },
                &mut refused
            ),
            Answer::Failed("the Kea of lan was not stopped: stop lan refused".to_owned())
        );
    }
}
