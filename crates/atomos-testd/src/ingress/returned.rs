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
//!
//! First the card goes and comes back once while the kernel refuses its
//! unit's run -- the pin of the card's link refused, the links' pins'
//! directory made unwritable for the program's account: the unit's run is
//! done with its own status ([`CARD_REFUSED`]), the refusal said once at
//! the journal's error level, the card unjudged -- which `xdp-attached`
//! names, with the kernel's reason -- and the unit not run again, its
//! device's upholding starting no unit that is active. The directory is
//! made writable again whatever came of it; the card's going and coming
//! back that follows judges it anew.

use atomos_ingress_definition::units::{CARD_REFUSED, card_instance};

use super::judged::judged_on;
use super::units::{PACE, Pace, Units, answered, undisturbed, within};
use super::{Kernel, REFUSAL_NAMED, program_on};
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
            Some(answered(
                refused(interface, socket, (&mut *kernel, &mut *units), &PACE)
                    .and_then(|()| returned((interface, network), socket, (kernel, units), &PACE)),
            ))
        }
        _ => None,
    }
}

/// The card `socket` of the bond of `interface` taken off and found again
/// while the kernel refuses its unit's run: the run done with its own
/// status, the card unjudged and named so with the kernel's reason, and
/// -- the refusal taken away whatever came of it -- the unit not run
/// again, the refusal said in its run once.
fn refused(
    interface: &str,
    socket: &str,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<(), String> {
    let unit = card_instance(socket);
    let Some((card, _)) = units.card(socket) else {
        return Err(format!(
            "no card is the socket {socket}: none of {interface}'s bond's is taken off its bus"
        ));
    };
    let first = units.ended(&unit)?.map(|ended| ended.invocation);
    units
        .unplug(&card)
        .map_err(|why| format!("the card {socket} ({card}) was not taken off its bus: {why}"))?;
    // The buses looked through again, and the refusal taken away, whatever
    // came before: the machine is left with its card and its unit's runs.
    // The refusal made once the unit stopped: the link its stop took away,
    // not refused.
    let laid = within(pace, || Ok(units.card(socket).is_none().then_some(())))
        .map_err(|why| format!("the card {socket} did not go: {why}"))
        .and_then(|()| {
            within(pace, || Ok(units.stopped(&unit)?.then_some(())))
                .map_err(|why| format!("{unit} did not stop as its card went: {why}"))
        })
        .and_then(|()| {
            units
                .refusing(true)
                .map_err(|why| format!("the kernel was not made to refuse {unit}'s run: {why}"))
        });
    let rescanned = units
        .rescan()
        .map_err(|why| format!("the buses were not looked through again: {why}"));
    let seen = laid
        .and(rescanned)
        .and_then(|()| refusal_seen(socket, &unit, first.as_deref(), (kernel, units), pace));
    let taken = units
        .refusing(false)
        .map_err(|why| format!("the kernel's refusal of {unit}'s run was not taken away: {why}"));
    let ended = seen.and_then(|ended| taken.map(|()| ended))?;
    if units.ended(&unit)?.map(|now| now.invocation) != Some(ended.invocation.clone()) {
        return Err(format!(
            "{unit} was run again after the kernel refused its run, which is its done"
        ));
    }
    let said = units.erred(&ended.invocation)?;
    if said.len() == 1 {
        Ok(())
    } else {
        Err(format!(
            "{unit}'s run the kernel refused said so {} times at the error level, where once: \
             {said:?}",
            said.len()
        ))
    }
}

/// The run of `unit` other than `first` ended within `pace.patience`, with
/// the refusal's status, and the card `socket` named unjudged with the
/// kernel's reason.
fn refusal_seen(
    socket: &str,
    unit: &str,
    first: Option<&str>,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<super::units::Ended, String> {
    let ended = within(pace, || {
        Ok(units
            .ended(unit)?
            .filter(|ended| Some(ended.invocation.as_str()) != first))
    })
    .map_err(|why| format!("{unit} did not end its run once the card {socket} was back: {why}"))?;
    if ended.status != i32::from(CARD_REFUSED) {
        return Err(format!(
            "{unit}'s run the kernel refused ended with the status {}, where a refusal's is \
             {CARD_REFUSED}",
            ended.status
        ));
    }
    let (name, _) = units
        .card(socket)
        .ok_or_else(|| format!("the card {socket} went again while its refusal was looked at"))?;
    match program_on(&name, kernel) {
        Err(why) if why.contains(REFUSAL_NAMED) => Ok(ended),
        Err(why) => Err(format!(
            "the card {socket} unjudged is not named with the kernel's reason: {why}"
        )),
        Ok(()) => Err(format!(
            "the image's program runs on the card {socket}, though the kernel refused its \
             unit's run"
        )),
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

    use super::{refused, returned};
    use crate::answer::Answer;
    use crate::ingress::Kernel;
    use crate::ingress::frames::made_up;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, kea, running};
    use crate::ingress::units::{Ended, Pace};

    /// The kernel: the image's program on a card while `on`, and a frame
    /// arriving on it judged as the network `judging`; an interface but
    /// `named` is not there; `refusal` the one its unit states.
    struct Card {
        on: Looks<bool>,
        judging: u32,
        named: &'static str,
        refusal: Option<&'static str>,
    }

    impl Kernel for Card {
        fn tag(&mut self) -> Result<u64, String> {
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn digest(&mut self) -> Result<String, String> {
            Ok(atomos_ingress_definition::layout::OBJECT_SHA256.to_owned())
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

        fn refused(&mut self, _: u32) -> Result<Option<String>, String> {
            Ok(self.refusal.map(str::to_owned))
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
            refusal: None,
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
            refusal: None,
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
            refusal: None,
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
            refusal: None,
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

    /// The card's unit.
    const UNIT: &str = "atomos-ingress-card@52:54:00:00:01:02.service";

    /// The kernel refusing the card's unit's run: no program on the card,
    /// the refusal its unit states.
    fn refusing() -> Card {
        Card {
            on: Looks::of([false]),
            judging: 2,
            named: "eth1",
            refusal: Some("the kernel refused bpf"),
        }
    }

    /// A run of the card's unit, done with `status`.
    fn run(invocation: &str, status: i32) -> Ended {
        Ended {
            invocation: invocation.to_owned(),
            status,
        }
    }

    /// [`machine`], the card's unit's run `a` done before the card goes,
    /// `b` with `status` once it is back, and `b` said once at the error
    /// level.
    fn refused_machine(status: i32) -> Machine {
        Machine {
            ended: BTreeMap::from([(
                UNIT.to_owned(),
                Looks::of([Ok(Some(run("a", 0))), Ok(None), Ok(Some(run("b", status)))]),
            )]),
            erred: BTreeMap::from([(
                "b".to_owned(),
                Ok(vec![
                    "the ingress program does not judge the card".to_owned(),
                ]),
            )]),
            ..machine()
        }
    }

    fn refusal_asked(machine: &mut Machine, kernel: &mut Card, pace: &Pace) -> String {
        match refused("trunk", "52:54:00:00:01:02", (kernel, machine), pace) {
            Ok(()) => "held".to_owned(),
            Err(why) => why,
        }
    }

    /// Verifies: REQ-FIREWALL-221. Technique: scenario. Oracle: specification.
    #[test]
    fn a_card_s_unit_s_run_the_kernel_refuses_is_done_named_said_once_and_not_run_again() {
        let mut units = refused_machine(3);
        assert_eq!(refusal_asked(&mut units, &mut refusing(), &PATIENT), "held");
        // The refusal laid while the card is gone, and taken away after.
        assert_eq!(
            units.asked,
            [
                "unplug eth1".to_owned(),
                "refuse".to_owned(),
                "rescan".to_owned(),
                "accept".to_owned(),
            ]
        );
        // Laid only once the unit stopped as its card went.
        let mut stopping = refused_machine(3);
        stopping.stopped = BTreeMap::from([(UNIT.to_owned(), Looks::of([Ok(false), Ok(true)]))]);
        assert_eq!(
            refusal_asked(&mut stopping, &mut refusing(), &PATIENT),
            "held"
        );
        // Then the card goes and comes back, and is judged anew.
        let mut whole = refused_machine(3);
        whole.cards = BTreeMap::from([(
            "52:54:00:00:01:02".to_owned(),
            Looks::of([
                Some(("eth1".to_owned(), 5)),
                None,
                Some(("eth1".to_owned(), 12)),
                Some(("eth1".to_owned(), 12)),
                None,
                Some(("eth1".to_owned(), 20)),
            ]),
        )]);
        let mut anew = Card {
            on: Looks::of([false, true]),
            ..refusing()
        };
        assert_eq!(
            super::about(
                &["trunk", "2", "0", "52:54:00:00:01:02"],
                &mut anew,
                &mut whole
            ),
            Some(Answer::Ok)
        );
        assert_eq!(
            whole.asked,
            [
                "unplug eth1".to_owned(),
                "refuse".to_owned(),
                "rescan".to_owned(),
                "accept".to_owned(),
                "unplug eth1".to_owned(),
                "rescan".to_owned(),
            ]
        );
    }

    /// Why the refusal on `units` failed, its drop-in taken away all the
    /// same.
    fn failed(mut units: Machine, kernel: &mut Card, pace: &Pace) -> String {
        let why = refusal_asked(&mut units, kernel, pace);
        assert_eq!(
            units.asked.last().map(String::as_str),
            Some("accept"),
            "{why}"
        );
        why
    }

    #[test]
    fn a_refusal_unseen_or_unnamed_fails_and_is_taken_away() {
        // Its run ended as it would have, or never ended.
        assert_eq!(
            failed(refused_machine(0), &mut refusing(), &PATIENT),
            format!(
                "{UNIT}'s run the kernel refused ended with the status 0, where a refusal's is 3"
            )
        );
        let mut unended = refused_machine(3);
        unended.ended = BTreeMap::from([(UNIT.to_owned(), Looks::of([Ok(Some(run("a", 0)))]))]);
        assert_eq!(
            failed(unended, &mut refusing(), &AT_ONCE),
            format!(
                "{UNIT} did not end its run once the card 52:54:00:00:01:02 was back: not \
                 within 0 s"
            )
        );
        // The card judged all the same, or unjudged and not named so.
        assert_eq!(
            failed(refused_machine(3), &mut judging(), &PATIENT),
            "the image's program runs on the card 52:54:00:00:01:02, though the kernel refused \
             its unit's run"
        );
        assert_eq!(
            failed(
                refused_machine(3),
                &mut Card {
                    refusal: None,
                    ..refusing()
                },
                &PATIENT
            ),
            "the card 52:54:00:00:01:02 unjudged is not named with the kernel's reason: no XDP \
             program runs on eth1"
        );
    }

    #[test]
    fn a_refusal_never_laid_run_again_said_twice_or_kept_fails() {
        // The card never went, the unit never stopped, or the refusal not
        // laid or not looked through again.
        let mut kept = refused_machine(3);
        kept.cards = BTreeMap::from([(
            "52:54:00:00:01:02".to_owned(),
            Looks::of([Some(("eth1".to_owned(), 5))]),
        )]);
        assert_eq!(
            failed(kept, &mut refusing(), &AT_ONCE),
            "the card 52:54:00:00:01:02 did not go: not within 0 s"
        );
        let mut running = refused_machine(3);
        running.stopped = BTreeMap::from([(UNIT.to_owned(), Looks::of([Ok(false)]))]);
        assert_eq!(
            failed(running, &mut refusing(), &AT_ONCE),
            format!("{UNIT} did not stop as its card went: not within 0 s")
        );
        let mut unlaid = refused_machine(3);
        unlaid.refusing = Some("refuse");
        assert_eq!(
            failed(unlaid, &mut refusing(), &PATIENT),
            format!("the kernel was not made to refuse {UNIT}'s run: refuse refused")
        );
        let mut unscanned = refused_machine(3);
        unscanned.refusing = Some("rescan");
        assert_eq!(
            failed(unscanned, &mut refusing(), &PATIENT),
            "the buses were not looked through again: rescan refused"
        );
        // Gone again while its refusal was looked at.
        let mut gone = refused_machine(3);
        gone.cards = BTreeMap::from([(
            "52:54:00:00:01:02".to_owned(),
            Looks::of([Some(("eth1".to_owned(), 5)), None]),
        )]);
        assert_eq!(
            failed(gone, &mut refusing(), &PATIENT),
            "the card 52:54:00:00:01:02 went again while its refusal was looked at"
        );
        // Run again, or the refusal said twice.
        let mut again = refused_machine(3);
        again.ended = BTreeMap::from([(
            UNIT.to_owned(),
            Looks::of([
                Ok(Some(run("a", 0))),
                Ok(Some(run("b", 3))),
                Ok(Some(run("c", 3))),
            ]),
        )]);
        assert_eq!(
            failed(again, &mut refusing(), &PATIENT),
            format!("{UNIT} was run again after the kernel refused its run, which is its done")
        );
        let mut twice = refused_machine(3);
        twice.erred = BTreeMap::from([("b".to_owned(), Ok(vec!["x".to_owned(), "y".to_owned()]))]);
        assert_eq!(
            failed(twice, &mut refusing(), &PATIENT),
            format!(
                "{UNIT}'s run the kernel refused said so 2 times at the error level, where once: \
                 [\"x\", \"y\"]"
            )
        );
        // The refusal not taken away.
        let mut kept = refused_machine(3);
        kept.refusing = Some("accept");
        assert_eq!(
            refusal_asked(&mut kept, &mut refusing(), &PATIENT),
            format!("the kernel's refusal of {UNIT}'s run was not taken away: accept refused")
        );
    }

    #[test]
    fn a_refusal_on_a_card_that_is_not_there_or_not_taken_off_is_not_laid() {
        let mut none = Machine {
            cards: BTreeMap::new(),
            ..refused_machine(3)
        };
        assert_eq!(
            refusal_asked(&mut none, &mut refusing(), &AT_ONCE),
            "no card is the socket 52:54:00:00:01:02: none of trunk's bond's is taken off its \
             bus"
        );
        let mut kept = refused_machine(3);
        kept.refusing = Some("unplug eth1");
        assert_eq!(
            refusal_asked(&mut kept, &mut refusing(), &AT_ONCE),
            "the card 52:54:00:00:01:02 (eth1) was not taken off its bus: unplug eth1 refused"
        );
        assert_eq!(kept.asked, ["unplug eth1"]);
        let mut unasked = refused_machine(3);
        unasked.ended =
            BTreeMap::from([(UNIT.to_owned(), Looks::of([Err("no manager".to_owned())]))]);
        assert_eq!(
            refusal_asked(&mut unasked, &mut refusing(), &AT_ONCE),
            "no manager"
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
