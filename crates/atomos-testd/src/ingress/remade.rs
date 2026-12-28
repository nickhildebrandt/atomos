// SPDX-License-Identifier: Apache-2.0

//! `xdp-vlan-remade <interface> <remaking>` (docs/boot/testd.md, decision
//! 0086): a VLAN NetworkManager takes down and makes again, its port
//! staying, is protected anew before its Kea answers on it.
//!
//! The claim's script has NetworkManager take the VLAN's interface down
//! and make it again -- another interface, with another index. Within
//! [`Pace::patience`], the network's unit -- stopped with the interface it
//! is bound to, started again by its appearing -- has attached the program,
//! and the network's Kea, started after it, holds a packet socket on the new
//! interface; every other network's Kea ran on in its start, and the
//! image's program runs where the network's frames are judged.

use super::late::back;
use super::units::{PACE, Pace, Units, answered, undisturbed, within};
use super::{Kernel, program_on};
use crate::answer::{Answer, Failing, Outcome};

/// The kind it answers.
pub(crate) const KIND: &str = "xdp-vlan-remade";

/// `xdp-vlan-remade` asked with `fields`: none where they are not an
/// interface and the script that makes it again.
pub(crate) fn about(
    fields: &[&str],
    kernel: &mut dyn Kernel,
    units: &mut dyn Units,
) -> Option<Answer> {
    match fields {
        [interface, remaking] => Some(answered(remade(
            interface,
            remaking,
            (kernel, units),
            &PACE,
        ))),
        _ => None,
    }
}

/// `interface` made again by `remaking`, and the program and its Kea back
/// on it in that order -- and, where it held, what was observed.
fn remade(
    interface: &str,
    remaking: &str,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<String, Failing> {
    let Some(index) = units.index(interface) else {
        return Err(Failing::new(
            Outcome::Otherwise,
            format!("{interface} is not there: nothing is made again"),
        ));
    };
    let before = units.keas()?;
    if !before.contains_key(interface) {
        return Err(Failing::new(
            Outcome::Stopped,
            format!("the Kea of {interface} does not run before it is made again"),
        ));
    }
    units
        .run(remaking)
        .map_err(|why| why.reworded(|why| format!("{interface} was not made again: {why}")))?;
    let again = within(pace, || {
        Ok(units.index(interface).filter(|now| *now != index))
    })
    .map_err(|why| {
        why.reworded(|why| format!("{interface} was not made again as another interface: {why}"))
    })?;
    back(interface, units, pace)?;
    undisturbed(units, &before, &[interface])?;
    let program = program_on(interface, kernel).map_err(|why| {
        Failing::new(
            Outcome::Otherwise,
            format!("once {interface} was made again, {why}"),
        )
    })?;
    Ok(format!(
        "{interface} made again at index {again} from {index}, its Kea after the program, {} \
         undisturbed: {program}",
        crate::answer::counted(before.len().saturating_sub(1), "other Kea", "other Keas")
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{about, remade};
    use crate::answer::{Answer, Failing, Outcome};
    use crate::ingress::late::tests::Attached;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, kea, running};
    use crate::ingress::units::{Kea, Pace};

    /// The remaking script, as the stand-in knows it.
    const REMAKING: &str = "remake guests";

    /// `guests` at 7, then at 12 once made again; the Keas as `looks` say;
    /// its unit active since 40.
    fn machine(looks: Vec<BTreeMap<String, Kea>>) -> Machine {
        Machine {
            indices: BTreeMap::from([("guests".to_owned(), Looks::of([Some(7), Some(12)]))]),
            keas: Looks(looks.into_iter().map(Ok).collect()),
            active: BTreeMap::from([("atomos-ingress@guests.service".to_owned(), Ok(Some(40)))]),
            ..Machine::default()
        }
    }

    fn asked(machine: &mut Machine, pace: &Pace) -> String {
        match remade("guests", REMAKING, (&mut Attached(true), machine), pace) {
            Ok(observed) => observed,
            Err(why) => why.to_string(),
        }
    }

    /// The Kea of `guests` as `guests` says, and of `lan` undisturbed.
    fn with(guests: Option<Kea>) -> BTreeMap<String, Kea> {
        let mut keas = running(&[("lan", kea("l", 1, &[3]))]);
        if let Some(guests) = guests {
            keas.insert("guests".to_owned(), guests);
        }
        keas
    }

    #[test]
    fn a_vlan_made_again_is_protected_before_its_kea_answers_on_it() {
        let mut units = machine(vec![
            with(Some(kea("a", 10, &[7]))),
            with(Some(kea("b", 50, &[12]))),
        ]);
        assert_eq!(
            asked(&mut units, &AT_ONCE),
            format!(
                "guests made again at index 12 from 7, its Kea after the program, 1 other Kea \
                 undisturbed: guests runs atomos_ingress tag 3b185187f1855c4c; its object's \
                 SHA-256 {}",
                atomos_ingress_definition::layout::COMPILER.object_sha256
            )
        );
        assert_eq!(units.asked, [REMAKING]);
    }

    #[test]
    fn a_vlan_not_made_again_or_its_kea_not_back_fails() {
        let mut same = machine(vec![with(Some(kea("a", 10, &[7])))]);
        same.indices
            .insert("guests".to_owned(), Looks::of([Some(7)]));
        assert_eq!(
            asked(&mut same, &AT_ONCE),
            "guests was not made again as another interface: not within 0 s"
        );
        let mut unserved = machine(vec![with(Some(kea("a", 10, &[7]))), with(None)]);
        assert_eq!(
            asked(&mut unserved, &AT_ONCE),
            "once guests was back at the index 12, its Kea did not start again holding a packet \
             socket on it: not within 0 s"
        );
        let mut refused = machine(vec![with(Some(kea("a", 10, &[7])))]);
        refused.refusing = Some(REMAKING);
        assert_eq!(
            asked(&mut refused, &AT_ONCE),
            "guests was not made again: remake guests refused"
        );
    }

    #[test]
    fn another_network_s_kea_stopped_or_the_program_not_back_fails() {
        let mut taken = machine(vec![
            with(Some(kea("a", 10, &[7]))),
            with(Some(kea("b", 50, &[12]))),
            running(&[("guests", kea("b", 50, &[12]))]),
        ]);
        assert_eq!(
            asked(&mut taken, &AT_ONCE),
            "the Kea of lan stopped: another network's stopped it"
        );
        let mut bare = machine(vec![
            with(Some(kea("a", 10, &[7]))),
            with(Some(kea("b", 50, &[12]))),
        ]);
        let answer = remade(
            "guests",
            REMAKING,
            (&mut Attached(false), &mut bare),
            &AT_ONCE,
        );
        assert_eq!(
            answer,
            Err(Failing::new(
                Outcome::Otherwise,
                "once guests was made again, no XDP program runs on guests".to_owned()
            ))
        );
    }

    /// Requirement: M3.226 -- the claim's own reads of the network's
    /// Kea finding it not running are a stopped unit: before it is made
    /// again, and at the last look of the wait once it is back -- what the
    /// rule held aside makes of it. Technique: equivalence partitioning
    /// over when the Kea is found not running. Oracle: the variant the
    /// check fails with.
    #[test]
    fn a_kea_the_check_finds_not_running_is_a_stopped_unit() {
        let checked = |machine: &mut Machine| {
            remade("guests", REMAKING, (&mut Attached(true), machine), &AT_ONCE)
        };
        let mut unserved = machine(vec![with(Some(kea("a", 10, &[7]))), with(None)]);
        assert_eq!(
            checked(&mut unserved),
            Err(Failing::new(
                Outcome::Stopped,
                "once guests was back at the index 12, its Kea did not start again holding a \
                 packet socket on it: not within 0 s"
                    .to_owned()
            ))
        );
        let mut serverless = machine(vec![with(None)]);
        assert_eq!(
            checked(&mut serverless),
            Err(Failing::new(
                Outcome::Stopped,
                "the Kea of guests does not run before it is made again".to_owned()
            ))
        );
    }

    #[test]
    fn nothing_there_or_no_kea_before_makes_nothing_again() {
        let mut gone = machine(vec![with(Some(kea("a", 10, &[7])))]);
        gone.indices.clear();
        assert_eq!(
            asked(&mut gone, &AT_ONCE),
            "guests is not there: nothing is made again"
        );
        let mut serverless = machine(vec![with(None)]);
        assert_eq!(
            asked(&mut serverless, &AT_ONCE),
            "the Kea of guests does not run before it is made again"
        );
        assert_eq!(serverless.asked, [] as [String; 0]);
    }

    #[test]
    fn asked_with_other_fields_it_is_no_claim_of_this_kind() {
        assert_eq!(
            about(&["guests"], &mut Attached(true), &mut Machine::default()),
            None
        );
        assert_eq!(
            about(
                &["guests", REMAKING],
                &mut Attached(true),
                &mut Machine::default()
            ),
            Some(Answer::Failed(
                "guests is not there: nothing is made again".to_owned()
            ))
        );
    }
}
