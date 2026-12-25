// SPDX-License-Identifier: Apache-2.0

//! `xdp-card-returned <interface> <number> <vlan> <socket>`
//! (docs/boot/testd.md, decision 0086): a card of a bond plugged in again
//! while the machine runs is judged for the bond's networks by a unit of
//! its own, and nothing of the bond's stops for it.
//!
//! The card the machine's binding names `socket` is taken off its bus.
//! Every network's Kea, the bond's networks' among them, runs on in the
//! start it ran in, while the card is gone and after: the bond stays, since
//! each of its networks' Kea is bound to its network's unit, which is bound
//! to the network's interface. Then the buses are looked
//! through again: the card comes back at a new index, as one plugged in
//! while the machine runs, and within [`Pace::patience`] its own unit has
//! judged it, under the name udev gives it, which is looked up again at each
//! look: the image's program runs on it, and a DHCP discovery tagged
//! `vlan` -- a priority tag where it is 0 -- arriving on it is judged as
//! the network's, numbered `number`.

use super::judged::judged_on;
use super::units::{PACE, Pace, Units, answered, undisturbed, within};
use super::{Kernel, program_on};
use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-card-returned";

/// `xdp-card-returned` asked with `fields`: none where they are not an
/// interface, a network's number, a VLAN and a socket.
pub(crate) fn about(
    fields: &[&str],
    kernel: &mut dyn Kernel,
    units: &mut dyn Units,
) -> Option<Answer> {
    match fields {
        [interface, number, vlan, socket] => {
            let network = (number.parse().ok()?, vlan.parse().ok()?);
            Some(answered(returned(
                (interface, network),
                socket,
                (kernel, units),
                &PACE,
            )))
        }
        _ => None,
    }
}

/// The card `socket` of the bond of `interface` taken off and found again,
/// the bond and every Kea running on, and the card judged for the network
/// numbered `number`, of the VLAN `vlan`, once it is back.
fn returned(
    (interface, (number, vlan)): (&str, (u32, u16)),
    socket: &str,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<(), String> {
    let Some((card, before)) = units.card(socket) else {
        return Err(format!(
            "no card is the socket {socket}: none of {interface}'s bond's is taken off its bus"
        ));
    };
    let keas = units.keas()?;
    if !keas.contains_key(interface) {
        return Err(format!(
            "the Kea of {interface} does not run before its bond's card {socket} is taken off \
             its bus"
        ));
    }
    units
        .unplug(&card)
        .map_err(|why| format!("the card {socket} ({card}) was not taken off its bus: {why}"))?;
    // The buses looked through again whatever the card's absence showed:
    // the machine is left with its card.
    let absent = within(pace, || Ok(units.card(socket).is_none().then_some(())))
        .map_err(|why| format!("the card {socket} did not go: {why}"))
        .and_then(|()| undisturbed(units, &keas, &[]));
    let rescanned = units
        .rescan()
        .map_err(|why| format!("the buses were not looked through again: {why}"));
    absent.and(rescanned)?;
    let back = within(pace, || {
        Ok(units.card(socket).filter(|(_, index)| *index != before))
    })
    .map_err(|why| format!("the card {socket} did not come back: {why}"))?;
    // Looked up again at each look: the kernel's name for the card is
    // udev's own a moment after the card is back.
    let mut seen = back;
    let mut last = String::new();
    within(pace, || {
        if let Some(now) = units.card(socket).filter(|(_, index)| *index != before) {
            seen = now;
        }
        let judged = program_on(&seen.0, kernel)
            .and_then(|()| judged_on(seen.clone(), interface, (number, vlan), kernel));
        Ok(judged.map_err(|why| last = why).ok())
    })
    .map_err(|why| {
        let (name, at) = &seen;
        format!("once the card {socket} was back as {name} at the index {at}, {last}: {why}")
    })?;
    undisturbed(units, &keas, &[])
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_ingress::xdp::loader::source;

    use super::returned;
    use crate::answer::Answer;
    use crate::ingress::Kernel;
    use crate::ingress::frames::made_up;
    use crate::ingress::units::Pace;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, kea, running};

    /// The kernel: the image's program on a card while `on`, and a frame
    /// arriving on it judged as the network `judging`; an interface but
    /// `named` is not there.
    struct Card {
        on: Looks<bool>,
        judging: u32,
        named: &'static str,
    }

    impl Kernel for Card {
        fn tag(&mut self) -> Result<u64, String> {
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn digest(&mut self) -> Result<String, String> {
            Ok(atomos_ingress::xdp::layout::OBJECT_SHA256.to_owned())
        }

        fn port(&mut self, interface: &str) -> Result<String, String> {
            if interface == self.named {
                Ok(interface.to_owned())
            } else {
                Err(format!("{interface} is not there"))
            }
        }

        fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
            Ok(vec![(port.to_owned(), 12)])
        }

        fn tried(&mut self, _: &[u8], at: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            let [a, b, c, d] = at.to_be_bytes();
            let hardware = made_up([0x02, 0x4a, a, b, c, d]);
            Ok(vec![BTreeSet::from([source(self.judging, hardware)])])
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
            Ok(if self.on.next().unwrap_or_default() {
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

    /// The program on the card from the first look, judging the network 2.
    fn judging() -> Card {
        Card {
            on: Looks::of([true]),
            judging: 2,
            named: "eth1",
        }
    }

    /// The card 52:54:00:00:01:02, `eth1` at 5, gone, and back at 12; the
    /// Keas of `trunk` and `lan` undisturbed.
    fn machine() -> Machine {
        let keas = running(&[("trunk", kea("t", 10, &[4])), ("lan", kea("l", 10, &[3]))]);
        Machine {
            cards: BTreeMap::from([(
                "52:54:00:00:01:02".to_owned(),
                Looks::of([
                    Some(("eth1".to_owned(), 5)),
                    None,
                    Some(("eth1".to_owned(), 12)),
                ]),
            )]),
            keas: Looks::of([Ok(keas)]),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine, kernel: &mut Card, pace: &Pace) -> String {
        match returned(
            ("trunk", (2, 0)),
            "52:54:00:00:01:02",
            (kernel, machine),
            pace,
        ) {
            Ok(()) => "held".to_owned(),
            Err(why) => why,
        }
    }

    #[test]
    fn a_bond_s_card_plugged_in_again_is_judged_and_nothing_of_the_bond_s_stops() {
        let mut units = machine();
        assert_eq!(asked(&mut units, &mut judging(), &PATIENT), "held");
        assert_eq!(units.asked, ["unplug eth1", "rescan"]);
        // The program came on the card a while after it was back.
        let mut late = machine();
        let mut coming = Card {
            on: Looks::of([false, false, true]),
            judging: 2,
            named: "eth1",
        };
        assert_eq!(asked(&mut late, &mut coming, &PATIENT), "held");
        // Back under the kernel's name and renamed by udev a moment later:
        // judged under the name it has by then.
        let mut renamed = Machine {
            cards: BTreeMap::from([(
                "52:54:00:00:01:02".to_owned(),
                Looks::of([
                    Some(("eth1".to_owned(), 5)),
                    None,
                    Some(("eth0".to_owned(), 12)),
                    Some(("eth0".to_owned(), 12)),
                    Some(("eth1".to_owned(), 12)),
                ]),
            )]),
            ..machine()
        };
        assert_eq!(asked(&mut renamed, &mut judging(), &PATIENT), "held");
        // A look that finds the card nowhere a moment, as udev renames it,
        // keeps the card it last found.
        let mut unseen = Machine {
            cards: BTreeMap::from([(
                "52:54:00:00:01:02".to_owned(),
                Looks::of([
                    Some(("eth1".to_owned(), 5)),
                    None,
                    Some(("eth1".to_owned(), 12)),
                    None,
                    Some(("eth1".to_owned(), 12)),
                ]),
            )]),
            ..machine()
        };
        assert_eq!(asked(&mut unseen, &mut judging(), &PATIENT), "held");
    }

    #[test]
    fn a_card_back_and_not_judged_or_judged_as_another_network_s_fails() {
        let mut bare = machine();
        let mut unjudged = Card {
            on: Looks::of([false]),
            judging: 2,
            named: "eth1",
        };
        assert_eq!(
            asked(&mut bare, &mut unjudged, &AT_ONCE),
            "once the card 52:54:00:00:01:02 was back as eth1 at the index 12, no XDP program \
             runs on eth1: not within 0 s"
        );
        let mut other = machine();
        let mut misjudging = Card {
            on: Looks::of([true]),
            judging: 1,
            named: "eth1",
        };
        assert_eq!(
            asked(&mut other, &mut misjudging, &AT_ONCE),
            "once the card 52:54:00:00:01:02 was back as eth1 at the index 12, a DHCP \
             discovery tagged 0 arriving on eth1 is judged as none of trunk's: the program \
             recorded nothing of it under the network's number 2: not within 0 s"
        );
    }

    #[test]
    fn a_kea_disturbed_while_the_card_is_gone_or_after_fails() {
        let keas =
            |trunk: &str| running(&[("trunk", kea(trunk, 10, &[4])), ("lan", kea("l", 10, &[3]))]);
        // The bond's Kea started again once the card was back, as a restart
        // of the bond's network's unit would start it.
        let mut restarted = machine();
        restarted.keas = Looks::of([Ok(keas("t")), Ok(keas("t")), Ok(keas("u"))]);
        assert_eq!(
            asked(&mut restarted, &mut judging(), &PATIENT),
            "the Kea of trunk was started again: another network's stopped it"
        );
        // Stopped while the card was gone.
        let mut stopped = machine();
        stopped.keas = Looks::of([Ok(keas("t")), Ok(running(&[("lan", kea("l", 10, &[3]))]))]);
        assert_eq!(
            asked(&mut stopped, &mut judging(), &PATIENT),
            "the Kea of trunk stopped: another network's stopped it"
        );
        assert_eq!(stopped.asked, ["unplug eth1", "rescan"]);
    }

    #[test]
    fn a_card_that_stays_gone_never_goes_or_is_not_there_fails() {
        let card = |looks: Vec<Option<(String, u32)>>| Machine {
            cards: BTreeMap::from([("52:54:00:00:01:02".to_owned(), Looks::of(looks))]),
            ..machine()
        };
        let eth1 = |index: u32| Some(("eth1".to_owned(), index));
        let mut staying = card(vec![eth1(5), None]);
        assert_eq!(
            asked(&mut staying, &mut judging(), &AT_ONCE),
            "the card 52:54:00:00:01:02 did not come back: not within 0 s"
        );
        // Back at the index it had: no card plugged in again.
        let mut same = card(vec![eth1(5), None, eth1(5)]);
        assert_eq!(
            asked(&mut same, &mut judging(), &AT_ONCE),
            "the card 52:54:00:00:01:02 did not come back: not within 0 s"
        );
        let mut kept = card(vec![eth1(5)]);
        assert_eq!(
            asked(&mut kept, &mut judging(), &AT_ONCE),
            "the card 52:54:00:00:01:02 did not go: not within 0 s"
        );
        // Looked through again all the same.
        assert_eq!(kept.asked, ["unplug eth1", "rescan"]);
        let mut none = card(vec![None]);
        assert_eq!(
            asked(&mut none, &mut judging(), &AT_ONCE),
            "no card is the socket 52:54:00:00:01:02: none of trunk's bond's is taken off its \
             bus"
        );
        assert_eq!(none.asked, [] as [String; 0]);
    }

    #[test]
    fn nothing_is_taken_off_where_the_kea_does_not_run_or_the_kernel_refuses() {
        let mut serverless = Machine {
            keas: Looks::of([Ok(running(&[("lan", kea("l", 10, &[3]))]))]),
            ..machine()
        };
        assert_eq!(
            asked(&mut serverless, &mut judging(), &AT_ONCE),
            "the Kea of trunk does not run before its bond's card 52:54:00:00:01:02 is taken \
             off its bus"
        );
        assert_eq!(serverless.asked, [] as [String; 0]);
        let mut unseen = Machine {
            keas: Looks::of([Err("no manager".to_owned())]),
            ..machine()
        };
        assert_eq!(asked(&mut unseen, &mut judging(), &AT_ONCE), "no manager");
        let mut refused = machine();
        refused.refusing = Some("unplug eth1");
        assert_eq!(
            asked(&mut refused, &mut judging(), &AT_ONCE),
            "the card 52:54:00:00:01:02 (eth1) was not taken off its bus: unplug eth1 refused"
        );
        let mut rescan = machine();
        rescan.refusing = Some("rescan");
        assert_eq!(
            asked(&mut rescan, &mut judging(), &AT_ONCE),
            "the buses were not looked through again: rescan refused"
        );
    }

    #[test]
    fn asked_with_its_four_fields_it_answers_and_else_it_is_no_claim() {
        let mut units = machine();
        assert_eq!(
            super::about(
                &["trunk", "2", "0", "52:54:00:00:01:09"],
                &mut judging(),
                &mut units
            ),
            Some(Answer::Failed(
                "no card is the socket 52:54:00:00:01:09: none of trunk's bond's is taken off \
                 its bus"
                    .to_owned()
            ))
        );
        for fields in [
            &["trunk", "2", "0"][..],
            &["trunk", "two", "0", "52:54:00:00:01:02"],
            &["trunk", "2", "4095x", "52:54:00:00:01:02"],
        ] {
            assert_eq!(
                super::about(fields, &mut judging(), &mut machine()),
                None,
                "{fields:?}"
            );
        }
        // Nothing else of the kernel's is asked of a card plugged in again.
        assert!(judging().verdicts(&[], &mut std::iter::empty()).is_err());
        assert!(judging().stopped(&[]).is_err());
    }
}
