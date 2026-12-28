// SPDX-License-Identifier: Apache-2.0

//! `xdp-late-port <interface> <network>...` (docs/boot/testd.md, decision
//! 0086): a card plugged in while the machine runs is protected before any
//! network's Kea answers on it, and the networks on other cards are served
//! on undisturbed.
//!
//! The card the interface's port is on is taken off its bus -- the port,
//! and every VLAN on it, gone -- and the Kea of each network of the claim,
//! the networks Kea serves on the card, stops with its interface, while
//! every other network's runs on in its start. Then the buses are looked
//! through again: the card comes back as a new interface, with a new index,
//! as one plugged in while the machine runs, and NetworkManager makes its
//! VLANs anew. Within [`Pace::patience`], for each network on the card, its
//! unit -- started again by its interface's appearing -- has attached the
//! program, and its Kea, started after it in a start of its own, holds a
//! packet socket on the interface: the unit became active before Kea's
//! start began. The image's program runs on the new port, and every other
//! network's Kea ran on throughout. A network whose interface systemd has
//! again, its device upholding not the network's unit, fails at once:
//! nothing starts the unit, and the whole [`Pace::patience`] would pass
//! for nothing (roadmap M0.549: the flagship's breaking run of 2026-12-26
//! waited 66.6 s for it).

use atomos_ingress_definition::units::instance;

use super::units::{PACE, Pace, Units, answered, kea_of, undisturbed, within};
use super::{Kernel, program_on};
use crate::answer::{Answer, Failing, Outcome};

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-late-port";

/// `xdp-late-port` asked with `fields`: none where they are not an
/// interface and the networks on its card, itself among them.
pub(crate) fn about(
    fields: &[&str],
    kernel: &mut dyn Kernel,
    units: &mut dyn Units,
) -> Option<Answer> {
    match fields {
        [interface, networks @ ..] if networks.contains(interface) => {
            Some(answered(late(interface, networks, (kernel, units), &PACE)))
        }
        _ => None,
    }
}

/// The card of `interface` taken off and found again, and the program and
/// the Kea of each of `networks` back on it in that order -- and, where it
/// held, what was observed.
fn late(
    interface: &str,
    networks: &[&str],
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<String, Failing> {
    if units.index(interface).is_none() {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!("{interface} is not there: no card of it is taken off its bus"),
        ));
    }
    let before = units.keas()?;
    if let Some(network) = networks
        .iter()
        .find(|network| !before.contains_key(**network))
    {
        return Err(Failing::new(
            Outcome::Stopped,
            format!(
                "the Kea of {network} does not run before {interface}'s card is taken off its bus"
            ),
        ));
    }
    units.unplug(interface).map_err(|why| {
        Failing::new(
            Outcome::Otherwise,
            format!("{interface}'s card was not taken off its bus: {why}"),
        )
    })?;
    // The buses looked through again whatever the card's absence showed:
    // the machine is left with its card.
    let absent = absent(interface, networks, units, pace)
        .and_then(|()| undisturbed(units, &before, networks));
    let rescanned = units.rescan().map_err(|why| {
        Failing::new(
            Outcome::Otherwise,
            format!("the buses were not looked through again: {why}"),
        )
    });
    absent.and(rescanned)?;
    for network in networks {
        back(network, units, pace)?;
    }
    undisturbed(units, &before, networks)?;
    let program = program_on(interface, kernel).map_err(|why| {
        Failing::new(
            Outcome::Otherwise,
            format!("once {interface} was back, {why}"),
        )
    })?;
    Ok(format!(
        "{interface}'s card back, the Kea of {} after the program, {} undisturbed: {program}",
        networks.join(", "),
        crate::answer::counted(
            before.len().saturating_sub(networks.len()),
            "other Kea",
            "other Keas"
        )
    ))
}

/// `network` back, and its Kea started again after its unit attached the
/// program, holding a socket on it -- a stopped unit where the last look
/// found its Kea not running, or its unit not active, and at once where
/// systemd has the network's device again and the device upholds not the
/// network's unit, which nothing then starts.
pub(super) fn back(network: &str, units: &mut dyn Units, pace: &Pace) -> Result<(), Failing> {
    let index = within(pace, || Ok(units.index(network)))
        .map_err(|why| why.reworded(|why| format!("{network} did not come back: {why}")))?;
    let unit = instance(network);
    // Whether the last look found the Kea or its unit not running: a look
    // that could not be made found nothing.
    let mut stopped = false;
    let (kea, attached) = within(pace, || {
        stopped = false;
        if let Some(upheld) = units.upheld(network)?
            && !upheld.contains(&unit)
        {
            return Err(Failing::new(
                Outcome::Stopped,
                format!(
                    "nothing starts {unit}: systemd has the device of {network} again, which \
                     upholds {}",
                    if upheld.is_empty() {
                        "nothing".to_owned()
                    } else {
                        upheld.into_iter().collect::<Vec<_>>().join(", ")
                    }
                ),
            ));
        }
        let Some(kea) = kea_of(units, network)? else {
            stopped = true;
            return Ok(None);
        };
        if !kea.sockets.contains(&index) {
            return Ok(None);
        }
        let attached = units.active_since(&unit)?;
        stopped = attached.is_none();
        Ok(attached.map(|attached| (kea, attached)))
    })
    .map_err(|why| {
        let said = |why: &str| {
            format!(
                "once {network} was back at the index {index}, its Kea did not start again \
                 holding a packet socket on it: {why}"
            )
        };
        match why {
            Failing {
                outcome: Outcome::Otherwise,
                why,
            } if stopped => Failing::new(Outcome::Stopped, said(&why)),
            why => why.reworded(said),
        }
    })?;
    if attached > kea.started {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!(
                "the Kea of {network} started again at {} us, before {unit} attached the program at \
             {attached} us: it answered on {network} before the program protected it",
                kea.started
            ),
        ));
    }
    Ok(())
}

/// `interface` gone within `pace.patience` of its card taken off, and the
/// Kea of each of `networks` with it.
fn absent(
    interface: &str,
    networks: &[&str],
    units: &mut dyn Units,
    pace: &Pace,
) -> Result<(), Failing> {
    within(pace, || Ok(units.index(interface).is_none().then_some(()))).map_err(|why| {
        why.reworded(|why| format!("{interface} did not go with its card: {why}"))
    })?;
    for network in networks {
        within(pace, || Ok(kea_of(units, network)?.is_none().then_some(()))).map_err(|why| {
            why.reworded(|why| format!("the Kea of {network} ran on without its interface: {why}"))
        })?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::late;
    use crate::answer::{Failing, Outcome};
    use crate::ingress::Kernel;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, kea, running};
    use crate::ingress::units::{Kea, Pace};

    /// The program on every port, the image's -- or on none.
    pub(crate) struct Attached(pub(crate) bool);

    impl Kernel for Attached {
        fn tag(&mut self) -> Result<u64, String> {
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn digest(&mut self) -> Result<String, String> {
            Ok(atomos_ingress_definition::layout::COMPILER
                .object_sha256
                .to_owned())
        }

        fn port(&mut self, interface: &str) -> Result<String, String> {
            Ok(interface.to_owned())
        }

        fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
            Ok(vec![(port.to_owned(), 9)])
        }

        fn tried(&mut self, _: &[u8], _: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            Err("not asked".to_owned())
        }

        fn shown(&mut self, _: &str) -> Result<String, String> {
            Ok(if self.0 {
                "    prog/xdp id 9 name atomos_ingress tag 3b185187f1855c4c jited\n".to_owned()
            } else {
                String::new()
            })
        }

        fn refused(&mut self, _: u32) -> Result<Option<String>, String> {
            Ok(None)
        }

        fn verdicts(
            &mut self,
            _: &[[u8; 6]],
            _: bool,
            _: &mut dyn Iterator<Item = (Vec<u8>, u32)>,
        ) -> Result<crate::ingress::Ran, String> {
            Err("not asked".to_owned())
        }

        fn stopped(&mut self, _: &[u8]) -> Result<crate::ingress::stopped::Stopped, String> {
            Err("not asked".to_owned())
        }
    }

    /// `lan` at 3, gone, and back at 9; the Keas as `looks` say; its unit
    /// active since `attached`.
    fn machine(looks: Vec<BTreeMap<String, Kea>>, attached: Option<u64>) -> Machine {
        Machine {
            indices: BTreeMap::from([("lan".to_owned(), Looks::of([Some(3), None, Some(9)]))]),
            keas: Looks(looks.into_iter().map(Ok).collect()),
            active: BTreeMap::from([("atomos-ingress@lan.service".to_owned(), Ok(attached))]),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine, attached: bool, pace: &Pace) -> String {
        match late("lan", &["lan"], (&mut Attached(attached), machine), pace) {
            Ok(observed) => observed,
            Err(why) => why.to_string(),
        }
    }

    /// The Kea of `lan` as `lan` says, and of `guests`, on another card,
    /// undisturbed.
    fn with(lan: Option<Kea>) -> BTreeMap<String, Kea> {
        let mut keas = running(&[("guests", kea("g", 1, &[5]))]);
        if let Some(lan) = lan {
            keas.insert("lan".to_owned(), lan);
        }
        keas
    }

    /// The Keas before, while the card is gone, and once it is back.
    fn right() -> Vec<BTreeMap<String, Kea>> {
        vec![
            with(Some(kea("a", 10, &[3]))),
            with(None),
            with(None),
            with(Some(kea("b", 50, &[9]))),
        ]
    }

    #[test]
    fn a_card_plugged_in_is_protected_before_its_kea_answers_on_it() {
        let mut units = machine(right(), Some(40));
        assert_eq!(
            asked(&mut units, true, &PATIENT),
            format!(
                "lan's card back, the Kea of lan after the program, 1 other Kea undisturbed: lan \
                 runs atomos_ingress tag 3b185187f1855c4c; its object's SHA-256 {}",
                atomos_ingress_definition::layout::COMPILER.object_sha256
            )
        );
        assert_eq!(units.asked, ["unplug lan", "rescan"]);
    }

    #[test]
    fn kea_before_the_program_or_the_program_not_on_the_new_port_fails() {
        let mut early = machine(right(), Some(60));
        assert_eq!(
            asked(&mut early, true, &PATIENT),
            "the Kea of lan started again at 50 us, before atomos-ingress@lan.service attached \
             the program at 60 us: it answered on lan before the program protected it"
        );
        let mut bare = machine(right(), Some(40));
        assert_eq!(
            asked(&mut bare, false, &PATIENT),
            "once lan was back, no XDP program runs on lan"
        );
    }

    #[test]
    fn its_kea_not_back_on_the_new_port_or_its_unit_not_active_fails() {
        let mut unserved = machine(
            vec![
                with(Some(kea("a", 10, &[3]))),
                with(None),
                with(None),
                with(Some(kea("b", 50, &[]))),
            ],
            Some(40),
        );
        assert_eq!(
            asked(&mut unserved, true, &AT_ONCE),
            "once lan was back at the index 9, its Kea did not start again holding a packet \
             socket on it: not within 0 s"
        );
        let mut inactive = machine(right(), None);
        assert_eq!(
            asked(&mut inactive, true, &AT_ONCE),
            "once lan was back at the index 9, its Kea did not start again holding a packet \
             socket on it: not within 0 s"
        );
        let mut unasked = machine(right(), Some(40));
        unasked.active.insert(
            "atomos-ingress@lan.service".to_owned(),
            Err("no manager".to_owned()),
        );
        assert_eq!(
            asked(&mut unasked, true, &AT_ONCE),
            "once lan was back at the index 9, its Kea did not start again holding a packet \
             socket on it: no manager"
        );
    }

    /// Requirement: M3.226 -- the claim's own reads of the network's
    /// Kea and unit finding them not running are a stopped unit: the Kea
    /// before the card is taken off, and the Kea or its unit at the last
    /// look of the wait once the card is back -- what the rule held aside
    /// makes of it; a Kea back without its socket is another answer.
    /// Technique: equivalence partitioning over what the last look found.
    /// Oracle: the variant the check fails with.
    #[test]
    fn a_kea_or_unit_the_check_finds_not_running_is_a_stopped_unit() {
        let checked =
            |machine: &mut Machine| late("lan", &["lan"], (&mut Attached(true), machine), &AT_ONCE);
        let not_back = "once lan was back at the index 9, its Kea did not start again holding a \
                        packet socket on it: not within 0 s";
        let mut unstarted = machine(
            vec![with(Some(kea("a", 10, &[3]))), with(None), with(None)],
            None,
        );
        assert_eq!(
            checked(&mut unstarted),
            Err(Failing::new(Outcome::Stopped, not_back.to_owned()))
        );
        let mut inactive = machine(right(), None);
        assert_eq!(
            checked(&mut inactive),
            Err(Failing::new(Outcome::Stopped, not_back.to_owned()))
        );
        let mut unserved = machine(
            vec![
                with(Some(kea("a", 10, &[3]))),
                with(None),
                with(None),
                with(Some(kea("b", 50, &[]))),
            ],
            Some(40),
        );
        assert_eq!(
            checked(&mut unserved),
            Err(Failing::new(Outcome::Otherwise, not_back.to_owned()))
        );
        let mut serverless = machine(vec![with(None)], Some(40));
        assert_eq!(
            checked(&mut serverless),
            Err(Failing::new(
                Outcome::Stopped,
                "the Kea of lan does not run before lan's card is taken off its bus".to_owned()
            ))
        );
    }

    /// Verifies: REQ-TEST-878. Technique: partition. Oracle:
    /// systemd.unit(5)'s `Upholds=`.
    #[test]
    fn a_network_back_whose_device_upholds_not_its_unit_fails_at_once() {
        // The breaker of ingress:late_port holds aside what starts a
        // network's unit as its interface appears, and the claim waited its
        // whole minute for a Kea nothing would start (66.6 s in the
        // flagship's breaking run of 2026-12-26). Partitions: the device had
        // again upholds nothing, another unit, the network's unit; systemd
        // not yet having it; asking it fails.
        let unit = "atomos-ingress@lan.service".to_owned();
        let other = "atomos-ingress@guests.service".to_owned();
        let said = |why: &str| {
            format!(
                "once lan was back at the index 9, its Kea did not start again holding a packet \
                 socket on it: {why}"
            )
        };
        for (upheld, answered) in [
            (
                Ok(Some(BTreeSet::new())),
                Err(Failing::new(
                    Outcome::Stopped,
                    said(
                        "nothing starts atomos-ingress@lan.service: systemd has the device of lan \
                         again, which upholds nothing",
                    ),
                )),
            ),
            (
                Ok(Some(BTreeSet::from([other.clone()]))),
                Err(Failing::new(
                    Outcome::Stopped,
                    said(
                        "nothing starts atomos-ingress@lan.service: systemd has the device of lan \
                         again, which upholds atomos-ingress@guests.service",
                    ),
                )),
            ),
            (Ok(Some(BTreeSet::from([other, unit]))), Ok(())),
            (Ok(None), Ok(())),
            (
                Err("no manager".to_owned()),
                Err(Failing::new(Outcome::Otherwise, said("no manager"))),
            ),
        ] {
            // However patient the claim: what nothing starts fails at the
            // first look.
            let mut units = machine(right(), Some(40));
            units.upheld.insert("lan".to_owned(), upheld.clone());
            assert_eq!(
                late("lan", &["lan"], (&mut Attached(true), &mut units), &PATIENT).map(|_| ()),
                answered,
                "{upheld:?}"
            );
        }
    }

    #[test]
    fn a_card_that_stays_gone_or_never_goes_fails_and_is_looked_for_again() {
        let mut staying = machine(right(), Some(40));
        staying
            .indices
            .insert("lan".to_owned(), Looks::of([Some(3), None]));
        assert_eq!(
            asked(&mut staying, true, &AT_ONCE),
            "lan did not come back: not within 0 s"
        );
        let mut kept = machine(right(), Some(40));
        kept.indices.insert("lan".to_owned(), Looks::of([Some(3)]));
        assert_eq!(
            asked(&mut kept, true, &AT_ONCE),
            "lan did not go with its card: not within 0 s"
        );
        assert_eq!(kept.asked, ["unplug lan", "rescan"]);
        let mut rescan = machine(right(), Some(40));
        rescan.refusing = Some("rescan");
        assert_eq!(
            asked(&mut rescan, true, &AT_ONCE),
            "the buses were not looked through again: rescan refused"
        );
    }

    #[test]
    fn its_kea_running_on_without_its_interface_or_another_s_stopped_fails() {
        let mut unbound = machine(vec![with(Some(kea("a", 10, &[3])))], Some(40));
        assert_eq!(
            asked(&mut unbound, true, &AT_ONCE),
            "the Kea of lan ran on without its interface: not within 0 s"
        );
        let mut taken = machine(
            vec![with(Some(kea("a", 10, &[3]))), BTreeMap::new()],
            Some(40),
        );
        assert_eq!(
            asked(&mut taken, true, &AT_ONCE),
            "the Kea of guests stopped: another network's stopped it"
        );
    }

    #[test]
    fn nothing_to_take_off_or_no_kea_before_takes_nothing_off() {
        let mut gone = machine(right(), Some(40));
        gone.indices.clear();
        assert_eq!(
            asked(&mut gone, true, &AT_ONCE),
            "lan is not there: no card of it is taken off its bus"
        );
        let mut serverless = machine(vec![with(None)], Some(40));
        assert_eq!(
            asked(&mut serverless, true, &AT_ONCE),
            "the Kea of lan does not run before lan's card is taken off its bus"
        );
        let mut refused = machine(right(), Some(40));
        refused.refusing = Some("unplug lan");
        assert_eq!(
            asked(&mut refused, true, &AT_ONCE),
            "lan's card was not taken off its bus: unplug lan refused"
        );
        assert_eq!(gone.asked, [] as [String; 0]);
        assert_eq!(serverless.asked, [] as [String; 0]);
    }

    #[test]
    fn asked_of_an_interface_among_its_networks_it_answers_and_else_it_is_no_claim() {
        assert_eq!(
            super::about(
                &["lan", "lan"],
                &mut Attached(true),
                &mut Machine::default()
            ),
            Some(crate::answer::Answer::Failed(
                "lan is not there: no card of it is taken off its bus".to_owned()
            ))
        );
        assert_eq!(
            super::about(&[], &mut Attached(true), &mut Machine::default()),
            None
        );
        // Nothing else of the kernel's is asked of a card plugged in.
        assert!(Attached(true).tried(&[], 9).is_err());
        assert!(
            Attached(true)
                .verdicts(&[], true, &mut std::iter::empty())
                .is_err()
        );
        // The interface not among the networks the claim names.
        assert_eq!(
            super::about(
                &["lan", "voice"],
                &mut Attached(true),
                &mut Machine::default()
            ),
            None
        );
    }
}
