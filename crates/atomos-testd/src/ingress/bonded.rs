// SPDX-License-Identifier: Apache-2.0

//! `xdp-bond-card <interface>` (docs/boot/testd.md, decision 0086 as
//! amended 2026-12-24): a card of a bond plugged in again while the machine
//! runs is protected again in place, and no network's Kea is disturbed.
//!
//! The network of `interface` arrives on a bond of two cards or more. The
//! first card of the bond is taken off its bus -- the bond, and the
//! interface on it, stay on the cards left -- and the buses are looked
//! through again: the card comes back as a new interface, with a new
//! index, and NetworkManager puts it into the bond again. Within
//! [`Pace::patience`] the image's program runs on every card of the bond
//! again, the new one among them: the network's unit, kept on while the
//! machine runs, was reloaded by the image's rule of udev's -- its reload
//! attaches the network again in place -- and not started again, which
//! systemd refuses it by hand; and every network's Kea runs on in the start
//! it ran in, the bond's own among them.

use atomos_ingress_definition::units::instance;

use super::units::{PACE, Pace, Units, answered, undisturbed, within};
use super::{Kernel, program_on};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-bond-card";

/// `xdp-bond-card` asked with `fields`: none where they are not one
/// interface.
pub(crate) fn about(
    fields: &[&str],
    kernel: &mut dyn Kernel,
    units: &mut dyn Units,
) -> Option<Answer> {
    match fields {
        [interface] => Some(answered(bond_card(interface, (kernel, units), &PACE))),
        _ => None,
    }
}

/// The first card of the bond `interface` arrives on taken off and found
/// again, and the program back on it with nothing started again -- and,
/// where it held, what was observed.
fn bond_card(
    interface: &str,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<String, String> {
    if units.index(interface).is_none() {
        return Err(format!(
            "{interface} is not there: no card of its bond is taken off its bus"
        ));
    }
    let unasked = |why: String| format!("not asked: {why}");
    let port = kernel.port(interface).map_err(unasked)?;
    let cards = kernel.cards(&port).map_err(unasked)?;
    let [(card, _), _, ..] = cards.as_slice() else {
        return Err(format!(
            "{interface} is on {port}, no bond of two cards or more: no card of it is taken off \
             with the bond kept"
        ));
    };
    let card = card.clone();
    let unit = instance(interface);
    let Some(attached) = units.active_since(&unit)? else {
        return Err(format!(
            "{unit} is not active before {card} is taken off its bus"
        ));
    };
    let before = units.keas()?;
    if !before.contains_key(interface) {
        return Err(format!(
            "the Kea of {interface} does not run before {card} is taken off its bus"
        ));
    }
    units.unplug(&card).map_err(|why| {
        format!("{card}, a card of {interface}'s bond {port}, was not taken off its bus: {why}")
    })?;
    // The buses looked through again whatever the card's absence showed:
    // the machine is left with its card.
    let gone = within(pace, || {
        Ok(kernel
            .cards(&port)?
            .iter()
            .all(|(name, _)| *name != card)
            .then_some(()))
    })
    .map_err(|why| format!("{card} did not leave the bond {port} with its card: {why}"));
    let rescanned = units
        .rescan()
        .map_err(|why| format!("the buses were not looked through again: {why}"));
    gone.and(rescanned)?;
    within(pace, || {
        Ok((kernel.cards(&port)?.len() >= cards.len()).then_some(()))
    })
    .map_err(|why| format!("{card} did not come back into the bond {port}: {why}"))?;
    let (mut unprotected, mut program) = (String::new(), String::new());
    within(pace, || {
        Ok(match program_on(interface, kernel) {
            Ok(seen) => {
                program = seen;
                Some(())
            }
            Err(why) => {
                unprotected = why;
                None
            }
        })
    })
    .map_err(|why| format!("once {card} was back in the bond {port}, {unprotected}: {why}"))?;
    if units.active_since(&unit)? != Some(attached) {
        return Err(format!(
            "{unit} was started again as {card} came back, where its reload attaches the \
             network in place: the network went unprotected for the moment between"
        ));
    }
    undisturbed(units, &before, &[])?;
    Ok(format!(
        "{card} out of the bond {port} and back, {unit} not started again, {} undisturbed: \
         {program}",
        crate::answer::counted(before.len(), "Kea", "Keas")
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::bond_card;
    use crate::ingress::Kernel;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, kea, running};
    use crate::ingress::units::{Kea, Pace, Units};

    /// The bond `trunk` of `lan`, its cards a look at a time, and whether
    /// the program runs on each card there.
    struct Bond {
        cards: Looks<Vec<(String, u32)>>,
        shown: bool,
    }

    impl Bond {
        /// `eth1` and `eth2` in the bond, `eth1` gone, and back as 9.
        fn plugged_in_again(shown: bool) -> Self {
            Self {
                cards: Looks::of([
                    vec![("eth1".to_owned(), 3), ("eth2".to_owned(), 4)],
                    vec![("eth2".to_owned(), 4)],
                    vec![("eth2".to_owned(), 4), ("eth1".to_owned(), 9)],
                ]),
                shown,
            }
        }
    }

    impl Kernel for Bond {
        fn tag(&mut self) -> Result<u64, String> {
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn digest(&mut self) -> Result<String, String> {
            Ok(atomos_ingress_definition::layout::COMPILER
                .object_sha256
                .to_owned())
        }

        fn port(&mut self, _: &str) -> Result<String, String> {
            Ok("trunk".to_owned())
        }

        fn cards(&mut self, _: &str) -> Result<Vec<(String, u32)>, String> {
            self.cards
                .next()
                .ok_or_else(|| "no card is looked at".to_owned())
        }

        fn tried(&mut self, _: &[u8], _: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            Err("not asked".to_owned())
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
            Ok(if self.shown {
                "    prog/xdp id 9 name atomos_ingress tag 3b185187f1855c4c jited\n".to_owned()
            } else {
                String::new()
            })
        }

        fn verdicts(
            &mut self,
            _: &[[u8; 6]],
            _: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<crate::ingress::Ran, String> {
            Err("not asked".to_owned())
        }

        fn stopped(&mut self, _: &[u8]) -> Result<crate::ingress::stopped::Stopped, String> {
            Err("not asked".to_owned())
        }
    }

    /// The Keas of `lan` and `guests`, both on the bond, in the starts they
    /// ran in.
    fn serving() -> BTreeMap<String, Kea> {
        running(&[("lan", kea("a", 10, &[5])), ("guests", kea("g", 1, &[6]))])
    }

    /// `lan` there throughout, its unit active since 40, and its Keas as
    /// `keas` say.
    fn machine(keas: Vec<BTreeMap<String, Kea>>) -> Machine {
        Machine {
            indices: BTreeMap::from([("lan".to_owned(), Looks::of([Some(5)]))]),
            keas: Looks(keas.into_iter().map(Ok).collect()),
            active: BTreeMap::from([("atomos-ingress@lan.service".to_owned(), Ok(Some(40)))]),
            ..Machine::default()
        }
    }

    fn asked(units: &mut dyn Units, bond: &mut Bond, pace: &Pace) -> String {
        match bond_card("lan", (bond, units), pace) {
            Ok(_) => "held".to_owned(),
            Err(why) => why,
        }
    }

    /// A stand-in whose network's unit says another start at its second
    /// look: a card answered by a restart.
    struct Restarted {
        machine: Machine,
        looked: u32,
    }

    impl Units for Restarted {
        fn index(&mut self, interface: &str) -> Option<u32> {
            self.machine.index(interface)
        }

        fn port(&mut self, interface: &str) -> Option<u32> {
            self.machine.port(interface)
        }

        fn run(&mut self, script: &str) -> Result<(), String> {
            self.machine.run(script)
        }

        fn keas(&mut self) -> Result<BTreeMap<String, Kea>, String> {
            self.machine.keas()
        }

        fn statement(&mut self, interface: &str) -> Result<Option<String>, String> {
            self.machine.statement(interface)
        }

        fn said(&mut self) -> Result<Vec<String>, String> {
            self.machine.said()
        }

        fn active_since(&mut self, unit: &str) -> Result<Option<u64>, String> {
            self.looked += 1;
            if self.looked > 1 {
                return Ok(Some(90));
            }
            self.machine.active_since(unit)
        }

        fn unplug(&mut self, interface: &str) -> Result<(), String> {
            self.machine.unplug(interface)
        }

        fn rescan(&mut self) -> Result<(), String> {
            self.machine.rescan()
        }

        fn processes(&mut self) -> Result<Vec<crate::ingress::units::Process>, String> {
            self.machine.processes()
        }

        fn hold(&mut self, address: &str) -> Result<crate::ingress::units::Held, String> {
            self.machine.hold(address)
        }

        fn release(&mut self, held: crate::ingress::units::Held) {
            self.machine.release(held);
        }

        fn cursor(&mut self) -> Result<String, String> {
            self.machine.cursor()
        }

        fn logged(&mut self, network: &str, after: &str, needle: &str) -> Result<bool, String> {
            self.machine.logged(network, after, needle)
        }
    }

    #[test]
    fn a_card_of_a_bond_plugged_in_again_is_protected_in_place_and_nothing_restarts() {
        let mut units = machine(vec![serving()]);
        let mut bond = Bond::plugged_in_again(true);
        assert_eq!(asked(&mut units, &mut bond, &PATIENT), "held");
        assert_eq!(units.asked, ["unplug eth1", "rescan"]);
        // What held says what was observed: the card, the unit and the
        // program on the bond.
        let mut units = machine(vec![serving()]);
        let mut bond = Bond::plugged_in_again(true);
        let said = bond_card("lan", (&mut bond, &mut units), &PATIENT).expect("held");
        assert!(
            said.starts_with(
                "eth1 out of the bond trunk and back, atomos-ingress@lan.service not started \
                 again, 2 Keas undisturbed: "
            ) && said.contains("atomos_ingress tag 3b185187f1855c4c"),
            "{said}"
        );
    }

    #[test]
    fn the_card_back_without_the_program_or_answered_by_a_restart_fails() {
        // The image's rule held aside: nothing attaches the network to the
        // card that came back.
        let mut units = machine(vec![serving()]);
        assert_eq!(
            asked(&mut units, &mut Bond::plugged_in_again(false), &AT_ONCE),
            "once eth1 was back in the bond trunk, no XDP program runs on lan's card eth2 of \
             the bond trunk: not within 0 s"
        );
        let mut restarted = Restarted {
            machine: machine(vec![serving()]),
            looked: 0,
        };
        assert_eq!(
            asked(&mut restarted, &mut Bond::plugged_in_again(true), &PATIENT),
            "atomos-ingress@lan.service was started again as eth1 came back, where its reload \
             attaches the network in place: the network went unprotected for the moment between"
        );
    }

    #[test]
    fn a_kea_started_again_or_stopped_by_the_card_fails() {
        let mut units = machine(vec![
            serving(),
            running(&[("lan", kea("b", 70, &[5])), ("guests", kea("g", 1, &[6]))]),
        ]);
        assert_eq!(
            asked(&mut units, &mut Bond::plugged_in_again(true), &PATIENT),
            "the Kea of lan was started again: another network's stopped it"
        );
    }

    #[test]
    fn a_card_that_stays_gone_or_never_goes_fails_and_is_looked_for_again() {
        let mut units = machine(vec![serving()]);
        let mut kept = Bond {
            cards: Looks::of([vec![("eth1".to_owned(), 3), ("eth2".to_owned(), 4)]]),
            shown: true,
        };
        assert_eq!(
            asked(&mut units, &mut kept, &AT_ONCE),
            "eth1 did not leave the bond trunk with its card: not within 0 s"
        );
        assert_eq!(units.asked, ["unplug eth1", "rescan"]);
        let mut units = machine(vec![serving()]);
        let mut staying = Bond {
            cards: Looks::of([
                vec![("eth1".to_owned(), 3), ("eth2".to_owned(), 4)],
                vec![("eth2".to_owned(), 4)],
            ]),
            shown: true,
        };
        assert_eq!(
            asked(&mut units, &mut staying, &AT_ONCE),
            "eth1 did not come back into the bond trunk: not within 0 s"
        );
        let mut units = machine(vec![serving()]);
        units.refusing = Some("rescan");
        assert_eq!(
            asked(&mut units, &mut Bond::plugged_in_again(true), &AT_ONCE),
            "the buses were not looked through again: rescan refused"
        );
    }

    #[test]
    fn nothing_to_take_off_takes_nothing_off() {
        let mut gone = machine(vec![serving()]);
        gone.indices.clear();
        assert_eq!(
            asked(&mut gone, &mut Bond::plugged_in_again(true), &AT_ONCE),
            "lan is not there: no card of its bond is taken off its bus"
        );
        let mut alone = machine(vec![serving()]);
        let mut one = Bond {
            cards: Looks::of([vec![("eth1".to_owned(), 3)]]),
            shown: true,
        };
        assert_eq!(
            asked(&mut alone, &mut one, &AT_ONCE),
            "lan is on trunk, no bond of two cards or more: no card of it is taken off with the \
             bond kept"
        );
        let mut inactive = machine(vec![serving()]);
        inactive.active.clear();
        assert_eq!(
            asked(&mut inactive, &mut Bond::plugged_in_again(true), &AT_ONCE),
            "atomos-ingress@lan.service is not active before eth1 is taken off its bus"
        );
        let mut serverless = machine(vec![BTreeMap::new()]);
        assert_eq!(
            asked(&mut serverless, &mut Bond::plugged_in_again(true), &AT_ONCE),
            "the Kea of lan does not run before eth1 is taken off its bus"
        );
        let mut refused = machine(vec![serving()]);
        refused.refusing = Some("unplug eth1");
        assert_eq!(
            asked(&mut refused, &mut Bond::plugged_in_again(true), &AT_ONCE),
            "eth1, a card of lan's bond trunk, was not taken off its bus: unplug eth1 refused"
        );
        let mut unknown = Bond {
            cards: Looks::default(),
            shown: true,
        };
        assert_eq!(
            asked(&mut machine(vec![serving()]), &mut unknown, &AT_ONCE),
            "not asked: no card is looked at"
        );
        for untouched in [gone, alone, inactive, serverless] {
            assert_eq!(untouched.asked, [] as [String; 0]);
        }
    }

    #[test]
    fn asked_of_one_interface_it_answers_and_else_it_is_no_claim() {
        assert_eq!(
            super::about(
                &["lan"],
                &mut Bond::plugged_in_again(true),
                &mut Machine::default()
            ),
            Some(crate::answer::Answer::Failed(
                "lan is not there: no card of its bond is taken off its bus".to_owned()
            ))
        );
        for fields in [&[][..], &["lan", "guests"][..]] {
            assert_eq!(
                super::about(
                    fields,
                    &mut Bond::plugged_in_again(true),
                    &mut Machine::default()
                ),
                None
            );
        }
        // Nothing else of the kernel's is asked of a bond's card.
        let mut bond = Bond::plugged_in_again(true);
        assert!(bond.tag().is_ok() && bond.digest().is_ok());
        assert!(bond.tried(&[], 9).is_err());
        assert!(bond.verdicts(&[], &mut std::iter::empty()).is_err());
        assert!(bond.stopped(&[]).is_err());
    }
}
