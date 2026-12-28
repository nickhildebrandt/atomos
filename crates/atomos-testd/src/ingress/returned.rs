// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd card-returned <interface> <number> <vlan> <socket> <card>`
//! (docs/boot/testd.md, decision 0086): a card of a bond plugged in again
//! while the machine runs is judged for the bond's networks by a unit of
//! its own, and nothing of the bond's stops for it.
//!
//! No claim an image carries asks it: it has the kernel refuse the card's
//! unit's run, which takes the program off the card, and atomos never takes
//! a protection away to see whether it may (D-20261224-1421, decision 0086
//! as amended 2026-12-24). The QEMU test of the router asks it, by a test
//! of the machine's own that runs this command, on a machine nobody uses;
//! atomos-config says what it is handed
//! (`atomos_config::expectations::card_returning`).
//!
//! The network of `interface` arrives on a bond of two cards or more, the
//! network's unit active. The card the machine's binding names `socket` --
//! whose unit is named by `card`, the first network on the bond and the
//! card's number there (`atomos_ingress_definition::units::card_name`) -- is
//! taken off its bus. Every network's Kea, the bond's networks' among
//! them, runs on in the start it ran in, while the card is gone and after:
//! the bond stays on the cards left, since each of its networks' Kea is
//! bound to its network's unit, which is bound to the network's interface.
//! Then the buses are looked through again: the card comes back at a new
//! index, as one plugged in while the machine runs, the bond holds as many
//! cards as before, and within [`Pace::patience`] the card's own unit has
//! judged it, under the name udev gives it, which is looked up again at
//! each look: the image's program runs on it, and a DHCP discovery tagged
//! `vlan` -- a priority tag where it is 0 -- arriving on it is judged as the
//! network's, numbered `number`; the program runs on every card of the bond,
//! and the network's unit is in the start it was in, never started again.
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

use atomos_ingress_definition::units::{CARD_REFUSED, card_instance, card_named, instance};

use super::judged::{drawn, judged_on};
use super::units::{PACE, Pace, Units, undisturbed, within};
use super::{Kernel, REFUSAL_NAMED, program_on};

/// The command it answers to.
pub(crate) const COMMAND: &str = "card-returned";

/// `card-returned` called with `arguments`: the card `socket` of the bond
/// of `interface`, whose unit is named by `card`, taken off and found
/// again while the kernel refuses its unit's run, then with nothing
/// refused, judged for the network numbered `number`, of the VLAN `vlan`.
///
/// # Errors
///
/// How it is called, where `arguments` are not an interface, a network's
/// number, a VLAN, a socket and a card's name, or what was not as it is to
/// be.
pub(crate) fn verb(
    arguments: &[String],
    kernel: &mut dyn Kernel,
    units: &mut dyn Units,
) -> Result<(), String> {
    let usage = || format!("usage: {COMMAND} <interface> <number> <vlan> <socket> <card>");
    let [interface, number, vlan, socket, card] = arguments else {
        return Err(usage());
    };
    let (Ok(number), Ok(vlan), Some(_)) = (number.parse(), vlan.parse(), card_named(card)) else {
        return Err(usage());
    };
    // Nothing taken off where the bond would not stay, or nothing protects
    // the network to begin with.
    kept(interface, socket, (&mut *kernel, &mut *units))?;
    refused(
        interface,
        (socket, card),
        (&mut *kernel, &mut *units),
        &PACE,
    )
    .and_then(|()| returned((interface, (number, vlan)), socket, (kernel, units), &PACE))
}

/// The bond the network of `interface` arrives on, of two cards or more --
/// one of them taken off, the bond stays on the cards left -- and when the
/// network's unit became active: the bond's name, its cards, and that time.
fn kept(
    interface: &str,
    socket: &str,
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
) -> Result<(String, usize, u64), String> {
    let unasked = |why: String| format!("not asked: {why}");
    let port = kernel.port(interface).map_err(unasked)?;
    let cards = kernel.cards(&port).map_err(unasked)?.len();
    if cards < 2 {
        return Err(format!(
            "{interface} is on {port}, no bond of two cards or more: no card of it is taken off \
             with the bond kept"
        ));
    }
    let unit = instance(interface);
    let Some(attached) = units.active_since(&unit)? else {
        return Err(format!(
            "{unit} is not active before the card {socket} is taken off its bus"
        ));
    };
    Ok((port, cards, attached))
}

/// The card `socket` of the bond of `interface`, whose unit is named by
/// `name`, taken off and found again while the kernel refuses its unit's
/// run: the run done with its own
/// status, the card unjudged and named so with the kernel's reason, and
/// -- the refusal taken away whatever came of it -- the unit not run
/// again, the refusal said in its run once.
fn refused(
    interface: &str,
    (socket, name): (&str, &str),
    (kernel, units): (&mut dyn Kernel, &mut dyn Units),
    pace: &Pace,
) -> Result<(), String> {
    let unit = card_instance(name);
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
    // Where the journal ends once the unit stopped, its stop's lines
    // written: what the refused run says is read after it, by the unit and
    // the lines of no unit that may be its own -- never by the run's
    // invocation. The unit stays active after its program (`RemainAfterExit=`),
    // and its stream's lines keep their invocation while it does
    // (measurement 0523), but its program runs as its own user, whose
    // stream's lines journald can leave with no unit and no invocation at
    // all (measurement 0431).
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
        })
        .and_then(|()| {
            units.cursor().map_err(|why| {
                format!("where the journal ends before {unit}'s refused run was not read: {why}")
            })
        });
    let rescanned = units
        .rescan()
        .map_err(|why| format!("the buses were not looked through again: {why}"));
    let seen = laid.and_then(|cursor| {
        rescanned?;
        refusal_seen(socket, &unit, first.as_deref(), (kernel, units), pace)
            .map(|ended| (ended, cursor))
    });
    let taken = units
        .refusing(false)
        .map_err(|why| format!("the kernel's refusal of {unit}'s run was not taken away: {why}"));
    let (ended, cursor) = seen.and_then(|seen| taken.map(|()| seen))?;
    if units.ended(&unit)?.map(|now| now.invocation) != Some(ended.invocation.clone()) {
        return Err(format!(
            "{unit} was run again after the kernel refused its run, which is its done"
        ));
    }
    let said = units.erred(&unit, &cursor)?;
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
        Ok(_) => Err(format!(
            "the image's program runs on the card {socket}, though the kernel refused its \
             unit's run"
        )),
    }
}

/// The card `socket` of the bond of `interface` taken off and found again,
/// the bond -- of two cards or more -- and every Kea running on, and the
/// card judged for the network numbered `number`, of the VLAN `vlan`, once
/// it is back in the bond: the program on every card of it, and the
/// network's unit in the start it was in.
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
    let (port, bonded, attached) = kept(interface, socket, (&mut *kernel, &mut *units))?;
    let unit = instance(interface);
    units
        .unplug(&card)
        .map_err(|why| format!("the card {socket} ({card}) was not taken off its bus: {why}"))?;
    // The buses looked through again whatever the card's absence showed:
    // the machine is left with its card.
    let absent = within(pace, || Ok(units.card(socket).is_none().then_some(())))
        .map_err(|why| format!("the card {socket} did not go: {why}"))
        .and_then(|()| undisturbed(units, &keas, &[]).map_err(String::from));
    let rescanned = units
        .rescan()
        .map_err(|why| format!("the buses were not looked through again: {why}"));
    absent.and(rescanned)?;
    let back = within(pace, || {
        Ok(units.card(socket).filter(|(_, index)| *index != before))
    })
    .map_err(|why| format!("the card {socket} did not come back: {why}"))?;
    within(pace, || {
        Ok((kernel.cards(&port)?.len() >= bonded).then_some(()))
    })
    .map_err(|why| format!("the card {socket} did not come back into the bond {port}: {why}"))?;
    // Looked up again at each look: the kernel's name for the card is
    // udev's own a moment after the card is back.
    let mut seen = back;
    let mut last = String::new();
    within(pace, || {
        if let Some(now) = units.card(socket).filter(|(_, index)| *index != before) {
            seen = now;
        }
        let judged = program_on(&seen.0, kernel)
            .and_then(|_| judged_on(seen.clone(), interface, (number, vlan), kernel, &mut drawn));
        Ok(judged.map_err(|why| last = why).ok())
    })
    .map_err(|why| {
        let (name, at) = &seen;
        format!("once the card {socket} was back as {name} at the index {at}, {last}: {why}")
    })?;
    // Every card of the bond judged, the card back among them: its return
    // took the program off none of the others.
    let mut unprotected = String::new();
    within(pace, || {
        Ok(program_on(interface, kernel)
            .map_err(|why| unprotected = why)
            .ok())
    })
    .map_err(|why| {
        format!("once the card {socket} was back in the bond {port}, {unprotected}: {why}")
    })?;
    if units.active_since(&unit)? != Some(attached) {
        return Err(format!(
            "{unit} was started again as the card {socket} came back, where the card's own unit \
             judges it: the network went unprotected for the moment between"
        ));
    }
    undisturbed(units, &keas, &[]).map_err(String::from)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_ingress::xdp::loader::source;

    use super::{refused, returned, verb};
    use crate::answer::Failing;
    use crate::ingress::Kernel;
    use crate::ingress::units::tests::stand::{AT_ONCE, Looks, Machine, PATIENT, kea, running};
    use crate::ingress::units::{Ended, Pace};

    /// The kernel: the image's program on a card while `on`, and a frame
    /// arriving on it judged as the network `judging`; an interface but
    /// `named` and the bond `trunk` is not there; `refusal` the one its
    /// unit states; the bond's cards a look at a time.
    struct Card {
        on: Looks<bool>,
        judging: u32,
        named: &'static str,
        refusal: Option<&'static str>,
        bond: Looks<Vec<(String, u32)>>,
    }

    /// `eth1` at 5 and `eth2` at 4 in the bond `trunk`, and `eth1` back at
    /// 12 beside `eth2`.
    fn plugged_in_again() -> Looks<Vec<(String, u32)>> {
        Looks::of([
            vec![("eth1".to_owned(), 5), ("eth2".to_owned(), 4)],
            vec![("eth2".to_owned(), 4), ("eth1".to_owned(), 12)],
        ])
    }

    impl Kernel for Card {
        fn tag(&mut self) -> Result<u64, String> {
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn digest(&mut self) -> Result<String, String> {
            Ok(atomos_ingress_definition::layout::COMPILER
                .object_sha256
                .to_owned())
        }

        fn port(&mut self, interface: &str) -> Result<String, String> {
            if interface == self.named || interface == "trunk" {
                Ok(interface.to_owned())
            } else {
                Err(format!("{interface} is not there"))
            }
        }

        fn cards(&mut self, port: &str) -> Result<Vec<(String, u32)>, String> {
            if port == "trunk" {
                self.bond
                    .next()
                    .ok_or_else(|| "no card is looked at".to_owned())
            } else {
                Ok(vec![(port.to_owned(), 12)])
            }
        }

        fn tried(&mut self, frame: &[u8], _: u32) -> Result<Vec<BTreeSet<[u8; 12]>>, String> {
            let hardware: [u8; 6] = frame[6..12].try_into().expect("a source");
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
            _: bool,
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
            bond: plugged_in_again(),
        }
    }

    /// The card 52:54:00:00:01:02, `eth1` at 5, gone, and back at 12; the
    /// Keas of `trunk` and `lan` undisturbed, and the unit of `trunk` active
    /// since 40 throughout.
    fn machine() -> Machine {
        let keas = running(&[("trunk", kea("t", 10, &[4])), ("lan", kea("l", 10, &[3]))]);
        Machine {
            active: BTreeMap::from([("atomos-ingress@trunk.service".to_owned(), Ok(Some(40)))]),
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
            bond: plugged_in_again(),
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
            bond: plugged_in_again(),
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
            bond: plugged_in_again(),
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
    const UNIT: &str = "atomos-ingress-card@trunk-1.service";

    /// The kernel refusing the card's unit's run: no program on the card,
    /// the refusal its unit states.
    fn refusing() -> Card {
        Card {
            on: Looks::of([false]),
            judging: 2,
            named: "eth1",
            refusal: Some("the kernel refused bpf"),
            bond: plugged_in_again(),
        }
    }

    /// A run of the card's unit, done with `status`.
    fn run(invocation: &str, status: i32) -> Ended {
        Ended {
            invocation: invocation.to_owned(),
            status,
        }
    }

    /// The cursor the refused run is read after: the journal's end once the
    /// card was taken off and the kernel made to refuse its unit's run, the
    /// stand-in's two acts before it -- never after the buses were looked
    /// through again, which starts the run.
    const MARKED: &str = "s=2";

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
                format!("{UNIT} after {MARKED}"),
                Ok(vec![
                    "the ingress program does not judge the card".to_owned(),
                ]),
            )]),
            ..machine()
        }
    }

    fn refusal_asked(machine: &mut Machine, kernel: &mut Card, pace: &Pace) -> String {
        match refused(
            "trunk",
            ("52:54:00:00:01:02", "trunk-1"),
            (kernel, machine),
            pace,
        ) {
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
            verb(
                &["trunk", "2", "0", "52:54:00:00:01:02", "trunk-1"].map(str::to_owned),
                &mut anew,
                &mut whole
            ),
            Ok(())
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
        twice.erred = BTreeMap::from([(
            format!("{UNIT} after {MARKED}"),
            Ok(vec!["x".to_owned(), "y".to_owned()]),
        )]);
        assert_eq!(
            failed(twice, &mut refusing(), &PATIENT),
            format!(
                "{UNIT}'s run the kernel refused said so 2 times at the error level, where once: \
                 [\"x\", \"y\"]"
            )
        );
        // Where the journal ends not read before the refused run: nothing
        // it said could be told from a run before it; the buses looked
        // through and the refusal taken away all the same.
        let mut unmarked = refused_machine(3);
        unmarked.refusing = Some("cursor");
        assert_eq!(
            refusal_asked(&mut unmarked, &mut refusing(), &PATIENT),
            format!("where the journal ends before {UNIT}'s refused run was not read: no journal")
        );
        assert_eq!(
            unmarked.asked,
            [
                "unplug eth1".to_owned(),
                "refuse".to_owned(),
                "rescan".to_owned(),
                "accept".to_owned(),
            ]
        );
        // What the refused run said is read after that cursor, by its unit.
        let mut elsewhere = refused_machine(3);
        elsewhere.erred = BTreeMap::from([(
            format!("{UNIT} after another"),
            Ok(vec![
                "the ingress program does not judge the card".to_owned(),
            ]),
        )]);
        assert_eq!(
            failed(elsewhere, &mut refusing(), &PATIENT),
            format!(
                "{UNIT}'s run the kernel refused said so 0 times at the error level, where once: []"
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
    fn called_with_its_five_arguments_it_answers_and_else_says_how() {
        let mut units = machine();
        assert_eq!(
            verb(
                &["trunk", "2", "0", "52:54:00:00:01:09", "trunk-1"].map(str::to_owned),
                &mut judging(),
                &mut units
            ),
            Err(
                "no card is the socket 52:54:00:00:01:09: none of trunk's bond's is taken off \
                 its bus"
                    .to_owned()
            )
        );
        for arguments in [
            &["trunk", "2", "0", "52:54:00:00:01:02"][..],
            &["trunk", "two", "0", "52:54:00:00:01:02", "trunk-1"],
            &["trunk", "2", "4095x", "52:54:00:00:01:02", "trunk-1"],
            &["trunk", "2", "0", "52:54:00:00:01:02", "52:54:00:00:01:02"],
        ] {
            let mut untouched = machine();
            let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
            assert_eq!(
                verb(&arguments, &mut judging(), &mut untouched),
                Err("usage: card-returned <interface> <number> <vlan> <socket> <card>".to_owned()),
                "{arguments:?}"
            );
            assert_eq!(untouched.asked, [] as [String; 0]);
        }
        // Nothing else of the kernel's is asked of a card plugged in again.
        assert!(
            judging()
                .verdicts(&[], true, &mut std::iter::empty())
                .is_err()
        );
        assert!(judging().stopped(&[]).is_err());
    }

    /// What `xdp-bond-card` asked of the kernel and the units, taken over
    /// (decision 0086 as amended 2026-12-24): the bond of two cards or
    /// more, the network's unit active and never started again, the card
    /// back in the bond, and the program on every card of it.
    #[test]
    fn a_bond_of_one_card_an_inactive_or_restarted_unit_or_a_card_out_of_the_bond_fails() {
        let mut alone = machine();
        let mut one = Card {
            bond: Looks::of([vec![("eth1".to_owned(), 5)]]),
            ..judging()
        };
        assert_eq!(
            asked(&mut alone, &mut one, &AT_ONCE),
            "trunk is on trunk, no bond of two cards or more: no card of it is taken off with the \
             bond kept"
        );
        assert_eq!(alone.asked, [] as [String; 0]);
        let mut inactive = machine();
        inactive.active.clear();
        assert_eq!(
            asked(&mut inactive, &mut judging(), &AT_ONCE),
            "atomos-ingress@trunk.service is not active before the card 52:54:00:00:01:02 is \
             taken off its bus"
        );
        assert_eq!(inactive.asked, [] as [String; 0]);
        // Back, but not in the bond.
        let mut outside = machine();
        let mut left = Card {
            bond: Looks::of([
                vec![("eth1".to_owned(), 5), ("eth2".to_owned(), 4)],
                vec![("eth2".to_owned(), 4)],
            ]),
            ..judging()
        };
        assert_eq!(
            asked(&mut outside, &mut left, &AT_ONCE),
            "the card 52:54:00:00:01:02 did not come back into the bond trunk: not within 0 s"
        );
        // The bond's other card left unjudged by the card's return.
        let mut other = machine();
        let mut bare = Card {
            on: Looks::of([true, false]),
            ..judging()
        };
        assert_eq!(
            asked(&mut other, &mut bare, &AT_ONCE),
            "once the card 52:54:00:00:01:02 was back in the bond trunk, no XDP program runs on \
             trunk's card eth2 of the bond trunk: not within 0 s"
        );
        // The network's unit started again as the card came back.
        let mut restarted = Restarted {
            machine: machine(),
            looked: 0,
        };
        assert_eq!(
            asked_of(&mut restarted, &mut judging(), &PATIENT),
            "atomos-ingress@trunk.service was started again as the card 52:54:00:00:01:02 came \
             back, where the card's own unit judges it: the network went unprotected for the \
             moment between"
        );
    }

    /// A stand-in whose network's unit says another start at its second
    /// look: a card answered by a restart.
    struct Restarted {
        machine: Machine,
        looked: u32,
    }

    impl crate::ingress::units::Units for Restarted {
        fn index(&mut self, interface: &str) -> Option<u32> {
            self.machine.index(interface)
        }

        fn port(&mut self, interface: &str) -> Option<u32> {
            self.machine.port(interface)
        }

        fn run(&mut self, script: &str) -> Result<(), Failing> {
            self.machine.run(script)
        }

        fn keas(&mut self) -> Result<BTreeMap<String, crate::ingress::units::Kea>, Failing> {
            self.machine.keas()
        }

        fn statement(&mut self, interface: &str) -> Result<Option<String>, String> {
            self.machine.statement(interface)
        }

        fn said(&mut self) -> Result<Vec<String>, Failing> {
            self.machine.said()
        }

        fn active_since(&mut self, unit: &str) -> Result<Option<u64>, Failing> {
            self.looked += 1;
            if self.looked > 1 {
                return Ok(Some(90));
            }
            self.machine.active_since(unit)
        }

        fn ended(&mut self, unit: &str) -> Result<Option<Ended>, String> {
            self.machine.ended(unit)
        }

        fn stopped(&mut self, unit: &str) -> Result<bool, String> {
            self.machine.stopped(unit)
        }

        fn erred(&mut self, unit: &str, cursor: &str) -> Result<Vec<String>, String> {
            self.machine.erred(unit, cursor)
        }

        fn card(&mut self, socket: &str) -> Option<(String, u32)> {
            self.machine.card(socket)
        }

        fn upheld(
            &mut self,
            interface: &str,
        ) -> Result<Option<std::collections::BTreeSet<String>>, String> {
            self.machine.upheld(interface)
        }

        fn unplug(&mut self, interface: &str) -> Result<(), String> {
            self.machine.unplug(interface)
        }

        fn rescan(&mut self) -> Result<(), String> {
            self.machine.rescan()
        }

        fn refusing(&mut self, refused: bool) -> Result<(), String> {
            self.machine.refusing(refused)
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

    /// [`asked`], of any stand-in of the units.
    fn asked_of(
        units: &mut dyn crate::ingress::units::Units,
        kernel: &mut Card,
        pace: &Pace,
    ) -> String {
        match returned(
            ("trunk", (2, 0)),
            "52:54:00:00:01:02",
            (kernel, units),
            pace,
        ) {
            Ok(()) => "held".to_owned(),
            Err(why) => why,
        }
    }
}
