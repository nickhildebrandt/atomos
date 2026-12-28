// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd held-back <interface> <holding> <releasing>`
//! (docs/boot/testd.md, decision 0086): a network's Kea answers nowhere the ingress program does not
//! protect, and every other network's serves on.
//!
//! No claim an image carries asks it: holding the program back takes it off
//! the network, and atomos never takes a protection away to see whether it
//! may (D-20261224-1421, the coordinator's ruling of 2026-12-25). The QEMU
//! test of the gateway asks it, by a test of the machine's own that runs
//! this command, on a machine nobody uses; an image's claim reads the
//! binding that holds the Kea back instead (`ingress:dhcp_held_back`).
//!
//! The program is held back from the interface by the script `holding`,
//! which atomos-config writes (`atomos_config::expectations::holding_back`)
//! and the test hands: the
//! network's unit started again and held in its start, attaching nothing --
//! its stop takes the network's entries and statement away. The network's
//! Kea, bound to the unit, is to stop within [`Pace::patience`] and hold no
//! packet socket on the interface for [`Pace::held`]: no socket, no DHCP
//! answer there. A Kea seen in that start with no job of systemd's queued
//! will never leave it -- the hold's restart of the network's unit (the
//! claim's script, `systemctl --no-block restart`) queued a restart of
//! every unit bound to it as the restart was made -- and fails the claim at
//! once, never after the whole [`Pace::patience`] (roadmap M0.549: the
//! flagship's breaking run of 2026-12-26 waited 65.5 s for it). Every other
//! network's Kea runs on in the start it ran in. Then the script that
//! releases it runs -- the unit attaching again, its Kea started after it --
//! and the network's Kea is to hold a socket on the interface again
//! within [`Pace::patience`]. The hold is a few seconds of one network's
//! DHCP, once a machine.

use super::units::{Kea, PACE, Pace, Units, kea_of, undisturbed, within};
use crate::answer::{Failing, Outcome};

/// The command it answers to.
pub(crate) const COMMAND: &str = "held-back";

/// `held-back` called with `arguments`: the program held back from the
/// interface they name by the script that holds it back, and released by
/// the script that releases it -- each script escaped as a claim's field
/// is ([`atomos_test_world::escape`]), since a program's argument in a
/// machine's file holds no line's end.
///
/// # Errors
///
/// How it is called, where `arguments` are not an interface and the two
/// scripts, or what was not as it is to be.
pub(crate) fn verb(arguments: &[String], units: &mut dyn Units) -> Result<(), String> {
    let [interface, holding, releasing] = arguments else {
        return Err(format!(
            "usage: {COMMAND} <interface> <holding> <releasing>"
        ));
    };
    let (holding, releasing) = (
        atomos_test_world::unescape(holding),
        atomos_test_world::unescape(releasing),
    );
    held_back(
        interface,
        Scripts {
            holding: &holding,
            releasing: &releasing,
        },
        units,
        &PACE,
    )
    .map(drop)
    .map_err(String::from)
}

/// The scripts that hold the program back from an interface and release
/// it, as the test hands them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scripts<'a> {
    /// What holds it back.
    pub(crate) holding: &'a str,
    /// What releases it.
    pub(crate) releasing: &'a str,
}

/// The Kea of `interface` without a socket on it while the program does
/// not protect it, and with one again once it does; every other network's
/// undisturbed -- and, where it held, what was observed.
fn held_back(
    interface: &str,
    scripts: Scripts<'_>,
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<String, Failing> {
    let Some(index) = units.index(interface) else {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!("{interface} is not there: nothing is held back from it"),
        ));
    };
    let before = units.keas()?;
    let Some(first) = before.get(interface).cloned() else {
        return Err(Failing::new(
            Outcome::Stopped,
            format!("the Kea of {interface} does not run before the program is held back from it"),
        ));
    };
    if let Err(why) = units.run(scripts.holding) {
        let _ = units.run(scripts.releasing);
        return Err(
            why.reworded(|why| format!("the program was not held back from {interface}: {why}"))
        );
    }
    let held = watched(interface, (index, &first), units, pace)
        .and_then(|()| undisturbed(units, &before, &[interface]));
    let restored = units
        .run(scripts.releasing)
        .map_err(|why| why.reworded(|why| format!("the program was not released: {why}")))
        .and_then(|()| restored(interface, index, units, pace))
        .and_then(|()| undisturbed(units, &before, &[interface]));
    held.and(restored).map(|()| {
        format!(
            "the Kea of {interface} held no packet socket on interface {index} while held back, \
             one again once released, and {} ran on undisturbed",
            crate::answer::counted(before.len().saturating_sub(1), "other Kea", "other Keas")
        )
    })
}

/// The Kea of `interface` out of its start `first` within
/// `pace.patience` -- stopped, or another start, and failed at once where
/// it is in that start with no job of systemd's that would move it out --
/// and holding no socket on `index` for `pace.held`.
fn watched(
    interface: &str,
    (index, first): (u32, &Kea),
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<(), Failing> {
    within(pace, || {
        Ok(match kea_of(units, interface)? {
            Some(kea) if kea.invocation == first.invocation && kea.job => None,
            Some(kea) if kea.invocation == first.invocation => {
                return Err(Failing::new(
                    Outcome::Otherwise,
                    "systemd holds no job of it that would stop it: nothing binds it to the \
                     network's unit"
                        .to_owned(),
                ));
            }
            _ => Some(()),
        })
    })
    .map_err(|why| {
        why.reworded(|why| {
            format!(
                "the Kea of {interface} ran on in its start while the program was held back \
                 from it: {why}"
            )
        })
    })?;
    throughout(pace, || {
        Ok(kea_of(units, interface)?
            .is_some_and(|kea| kea.sockets.contains(&index))
            .then(|| {
                format!(
                    "the Kea of {interface} holds a packet socket on it while the program does \
                     not protect it: it answers DHCP there with no limit in front of it"
                )
            }))
    })
}

/// That `wrong` finds nothing wrong for `pace.held`, looked at every
/// `pace.look`: the first wrong it finds, or why it could not look.
///
/// # Errors
///
/// What `wrong` found, or why it did not look.
pub(super) fn throughout<E: From<String>>(
    pace: &Pace,
    mut wrong: impl FnMut() -> Result<Option<String>, E>,
) -> Result<(), E> {
    let from = std::time::Instant::now();
    loop {
        if let Some(why) = wrong()? {
            return Err(why.into());
        }
        if from.elapsed() >= pace.held {
            return Ok(());
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "Kea looked at again within the window it is watched: that no socket is \
                      opened for the whole window is the claim, and the kernel announces no \
                      socket's opening"
        )]
        std::thread::sleep(pace.look);
    }
}

/// The Kea of `interface` holding a socket on `index` again within
/// `pace.patience` -- a stopped unit where the last look found it not
/// running.
fn restored(
    interface: &str,
    index: u32,
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<(), Failing> {
    // Whether the last look found it not running: a look that could not
    // be made found nothing.
    let mut stopped = false;
    within(pace, || {
        stopped = false;
        let kea = kea_of(units, interface)?;
        stopped = kea.is_none();
        Ok(kea.filter(|kea| kea.sockets.contains(&index)).map(drop))
    })
    .map_err(|why| {
        let said = |why: &str| {
            format!(
                "the Kea of {interface} holds no packet socket on it once the program protects \
                 it again: {why}"
            )
        };
        match why {
            Failing {
                outcome: Outcome::Otherwise,
                why,
            } if stopped => Failing::new(Outcome::Stopped, said(&why)),
            why => why.reworded(said),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Scripts, held_back, verb};
    use crate::answer::{Failing, Outcome};
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, WATCHING, kea};
    use crate::ingress::units::{Kea, Pace};

    /// The scripts, as the stand-in knows them.
    const SCRIPTS: Scripts<'static> = Scripts {
        holding: "hold back guests",
        releasing: "release",
    };

    fn machine(looks: Vec<Result<BTreeMap<String, Kea>, String>>) -> Machine {
        Machine {
            indices: BTreeMap::from([("guests".to_owned(), Looks::of([Some(5)]))]),
            keas: Looks(looks.into()),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine, pace: &Pace) -> String {
        match held_back("guests", SCRIPTS, machine, pace) {
            Ok(observed) => observed,
            Err(why) => why.to_string(),
        }
    }

    /// The Keas of a look: `lan` and `guests`, each in its start.
    fn both(lan: Option<Kea>, guests: Option<Kea>) -> BTreeMap<String, Kea> {
        lan.map(|kea| ("lan".to_owned(), kea))
            .into_iter()
            .chain(guests.map(|kea| ("guests".to_owned(), kea)))
            .collect()
    }

    /// The Kea of `lan`, undisturbed throughout.
    fn lan() -> Kea {
        kea("l", 1, &[3])
    }

    /// `kea` with a job of systemd's queued: on its way out of its start.
    fn leaving(kea: Kea) -> Kea {
        Kea { job: true, ..kea }
    }

    #[test]
    fn its_kea_without_a_socket_while_held_back_and_with_one_once_released_holds() {
        let mut units = machine(vec![
            // Before the hold.
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            // The old start still, its stop queued, then stopped, watched,
            // the others looked at.
            Ok(both(Some(lan()), Some(leaving(kea("a", 1, &[5]))))),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), None)),
            // Released: not yet, then on it again; the others looked at.
            Ok(both(Some(lan()), Some(kea("c", 3, &[])))),
            Ok(both(Some(lan()), Some(kea("c", 3, &[5])))),
            Ok(both(Some(lan()), Some(kea("c", 3, &[5])))),
        ]);
        assert_eq!(
            asked(&mut units, &PATIENT),
            "the Kea of guests held no packet socket on interface 5 while held back, one again \
             once released, and 1 other Kea ran on undisturbed"
        );
        // Watched for a while: looked at again, and answering at the second
        // look of the watch.
        let mut watched = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), Some(kea("c", 3, &[5])))),
        ]);
        assert_eq!(
            asked(&mut watched, &WATCHING),
            "the Kea of guests holds a packet socket on it while the program does not protect it: it answers DHCP there with no limit in front of it"
        );
        assert_eq!(units.asked, ["hold back guests", "release"]);
    }

    /// Verifies: REQ-TEST-877. Technique: partition. Oracle:
    /// systemd.unit(5)'s `BindsTo=`: a unit bound to one restarted is
    /// restarted with it, its job queued as the restart is.
    #[test]
    fn its_kea_running_on_or_answering_where_the_program_does_not_protect_fails() {
        // Its start with no job of systemd's queued: it fails at once,
        // however patient the claim.
        let mut bound_to_nothing = machine(vec![Ok(both(Some(lan()), Some(kea("a", 1, &[5]))))]);
        assert_eq!(
            asked(&mut bound_to_nothing, &PATIENT),
            "the Kea of guests ran on in its start while the program was held back from it: \
             systemd holds no job of it that would stop it: nothing binds it to the network's \
             unit"
        );
        // Released all the same.
        assert_eq!(bound_to_nothing.asked, ["hold back guests", "release"]);
        // Its stop queued, and never done within the claim's patience.
        let mut slow = machine(vec![Ok(both(
            Some(lan()),
            Some(leaving(kea("a", 1, &[5]))),
        ))]);
        assert_eq!(
            asked(&mut slow, &AT_ONCE),
            "the Kea of guests ran on in its start while the program was held back from it: \
             not within 0 s"
        );
        let mut answering = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), Some(kea("b", 2, &[5])))),
        ]);
        assert_eq!(
            asked(&mut answering, &PATIENT),
            "the Kea of guests holds a packet socket on it while the program does not protect \
             it: it answers DHCP there with no limit in front of it"
        );
        let mut unseen = machine(vec![Err("no manager".to_owned())]);
        assert_eq!(asked(&mut unseen, &AT_ONCE), "no manager");
    }

    #[test]
    fn another_network_s_kea_stopped_by_the_hold_fails() {
        let mut units = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(None, None)),
        ]);
        assert_eq!(
            asked(&mut units, &AT_ONCE),
            "the Kea of lan stopped: another network's stopped it"
        );
    }

    /// Requirement: M3.226 -- the claim's own reads of the network's
    /// Kea finding it not running are a stopped unit: before the hold, and
    /// at the last look of the wait for it once released; one that runs
    /// on, or runs without its socket, is another answer. Technique:
    /// equivalence partitioning over what the last look found. Oracle: the
    /// variant the check fails with.
    #[test]
    fn a_kea_the_check_finds_not_running_is_a_stopped_unit() {
        let mut serverless = machine(vec![Ok(both(Some(lan()), None))]);
        assert_eq!(
            held_back("guests", SCRIPTS, &mut serverless, &AT_ONCE),
            Err(Failing::new(
                Outcome::Stopped,
                "the Kea of guests does not run before the program is held back from it".to_owned()
            ))
        );
        let mut not_back = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), None)),
        ]);
        assert_eq!(
            held_back("guests", SCRIPTS, &mut not_back, &AT_ONCE),
            Err(Failing::new(
                Outcome::Stopped,
                "the Kea of guests holds no packet socket on it once the program protects it \
                 again: not within 0 s"
                    .to_owned()
            ))
        );
        let mut socketless = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), None)),
            Ok(both(Some(lan()), Some(kea("c", 3, &[])))),
        ]);
        assert_eq!(
            held_back("guests", SCRIPTS, &mut socketless, &AT_ONCE),
            Err(Failing::new(
                Outcome::Otherwise,
                "the Kea of guests holds no packet socket on it once the program protects it \
                 again: not within 0 s"
                    .to_owned()
            ))
        );
        let mut ran_on = machine(vec![Ok(both(
            Some(lan()),
            Some(leaving(kea("a", 1, &[5]))),
        ))]);
        assert_eq!(
            held_back("guests", SCRIPTS, &mut ran_on, &AT_ONCE),
            Err(Failing::new(
                Outcome::Otherwise,
                "the Kea of guests ran on in its start while the program was held back from it: \
                 not within 0 s"
                    .to_owned()
            ))
        );
    }

    #[test]
    fn its_kea_not_back_on_the_interface_once_released_fails() {
        let mut units = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), None)),
        ]);
        assert_eq!(
            asked(&mut units, &AT_ONCE),
            "the Kea of guests holds no packet socket on it once the program protects it again: \
             not within 0 s"
        );
        let mut refused = machine(vec![
            Ok(both(Some(lan()), Some(kea("a", 1, &[5])))),
            Ok(both(Some(lan()), None)),
        ]);
        refused.refusing = Some("release");
        assert_eq!(
            asked(&mut refused, &AT_ONCE),
            "the program was not released: release refused"
        );
    }

    #[test]
    fn a_hold_refused_an_interface_not_there_or_no_kea_holds_nothing_back() {
        let mut refused = machine(vec![Ok(both(None, Some(kea("a", 1, &[5]))))]);
        refused.refusing = Some("hold back guests");
        assert_eq!(
            asked(&mut refused, &AT_ONCE),
            "the program was not held back from guests: hold back guests refused"
        );
        assert_eq!(refused.asked, ["hold back guests", "release"]);
        let mut gone = machine(vec![Ok(BTreeMap::new())]);
        gone.indices.clear();
        assert_eq!(
            asked(&mut gone, &AT_ONCE),
            "guests is not there: nothing is held back from it"
        );
        let mut serverless = machine(vec![Ok(both(Some(lan()), None))]);
        assert_eq!(
            asked(&mut serverless, &AT_ONCE),
            "the Kea of guests does not run before the program is held back from it"
        );
        assert_eq!(gone.asked, [] as [String; 0]);
        assert_eq!(serverless.asked, [] as [String; 0]);
    }

    #[test]
    fn called_with_an_interface_and_its_scripts_it_holds_back_and_else_says_how() {
        for arguments in [&[][..], &["guests".to_owned()][..]] {
            assert_eq!(
                verb(arguments, &mut Machine::default()),
                Err("usage: held-back <interface> <holding> <releasing>".to_owned())
            );
        }
        let mut refused = machine(vec![Ok(both(None, Some(kea("a", 1, &[5]))))]);
        refused.refusing = Some("hold\nback guests");
        // Each script read back as it was before it was escaped.
        let arguments = ["guests", "hold\\nback guests", "release"].map(str::to_owned);
        assert_eq!(
            verb(&arguments, &mut refused),
            Err("the program was not held back from guests: hold\nback guests refused".to_owned())
        );
        // Refused, it is released at once.
        assert_eq!(refused.asked, ["hold\nback guests", "release"]);
    }
}
