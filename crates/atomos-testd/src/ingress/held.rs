// SPDX-License-Identifier: Apache-2.0

//! `dhcp-held-back <interface> <holding> <releasing>` (docs/boot/testd.md,
//! decision 0086): a network's Kea answers nowhere the ingress program does
//! not protect, and every other network's serves on.
//!
//! The program is held back from the interface by the claim's script: the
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

use super::units::{Kea, PACE, Pace, Units, answered, kea_of, undisturbed, within};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "dhcp-held-back";

/// `dhcp-held-back` asked with `fields`: none where they are not an
/// interface and the scripts that hold the program back from it and
/// release it.
pub(crate) fn about(fields: &[&str], units: &mut dyn Units) -> Option<Answer> {
    match fields {
        [interface, holding, releasing] => Some(answered(held_back(
            interface,
            Scripts { holding, releasing },
            units,
            &PACE,
        ))),
        _ => None,
    }
}

/// The scripts that hold the program back from an interface and release
/// it, as the claim hands them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Scripts<'a> {
    /// What holds it back.
    pub(crate) holding: &'a str,
    /// What releases it.
    pub(crate) releasing: &'a str,
}

/// The Kea of `interface` without a socket on it while the program does
/// not protect it, and with one again once it does; every other network's
/// undisturbed.
fn held_back(
    interface: &str,
    scripts: Scripts<'_>,
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<(), String> {
    let Some(index) = units.index(interface) else {
        return Err(format!(
            "{interface} is not there: nothing is held back from it"
        ));
    };
    let before = units.keas()?;
    let Some(first) = before.get(interface).cloned() else {
        return Err(format!(
            "the Kea of {interface} does not run before the program is held back from it"
        ));
    };
    if let Err(why) = units.run(scripts.holding) {
        let _ = units.run(scripts.releasing);
        return Err(format!(
            "the program was not held back from {interface}: {why}"
        ));
    }
    let held = watched(interface, (index, &first), units, pace)
        .and_then(|()| undisturbed(units, &before, &[interface]));
    let restored = units
        .run(scripts.releasing)
        .map_err(|why| format!("the program was not released: {why}"))
        .and_then(|()| restored(interface, index, units, pace))
        .and_then(|()| undisturbed(units, &before, &[interface]));
    held.and(restored)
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
) -> Result<(), String> {
    within(pace, || {
        Ok(match kea_of(units, interface)? {
            Some(kea) if kea.invocation == first.invocation && kea.job => None,
            Some(kea) if kea.invocation == first.invocation => {
                return Err(
                    "systemd holds no job of it that would stop it: nothing binds it to the \
                     network's unit"
                        .to_owned(),
                );
            }
            _ => Some(()),
        })
    })
    .map_err(|why| {
        format!(
            "the Kea of {interface} ran on in its start while the program was held back from \
             it: {why}"
        )
    })?;
    let from = std::time::Instant::now();
    loop {
        if kea_of(units, interface)?.is_some_and(|kea| kea.sockets.contains(&index)) {
            return Err(format!(
                "the Kea of {interface} holds a packet socket on it while the program does not \
                 protect it: it answers DHCP there with no limit in front of it"
            ));
        }
        if from.elapsed() >= pace.held {
            return Ok(());
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "Kea looked at again within the window it is watched: that it opens no \
                      packet socket for the whole window is the claim, and the kernel announces \
                      no socket's opening"
        )]
        std::thread::sleep(pace.look);
    }
}

/// The Kea of `interface` holding a socket on `index` again within
/// `pace.patience`.
fn restored(interface: &str, index: u32, units: &mut dyn Units, pace: &Pace) -> Result<(), String> {
    within(pace, || {
        Ok(kea_of(units, interface)?
            .filter(|kea| kea.sockets.contains(&index))
            .map(drop))
    })
    .map_err(|why| {
        format!(
            "the Kea of {interface} holds no packet socket on it once the program protects it \
             again: {why}"
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Scripts, about, held_back};
    use crate::answer::Answer;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, WATCHING, kea};
    use crate::ingress::units::{Kea, Pace};

    /// The scripts the claim hands, as the stand-in knows them.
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
            Ok(()) => "held".to_owned(),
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
        assert_eq!(asked(&mut units, &PATIENT), "held");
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
    fn asked_with_other_fields_it_is_no_claim_of_this_kind() {
        assert_eq!(about(&["guests"], &mut Machine::default()), None);
        let mut refused = machine(vec![Ok(both(None, Some(kea("a", 1, &[5]))))]);
        refused.refusing = Some("hold back guests");
        assert_eq!(
            about(&["guests", "hold back guests", "release"], &mut refused),
            Some(Answer::Failed(
                "the program was not held back from guests: hold back guests refused".to_owned()
            ))
        );
    }
}
