// SPDX-License-Identifier: Apache-2.0

//! A name's claims, asked as a client the machine hands addresses to: a
//! name the router never gives (`name-refused`), one the first client to
//! ask for it holds (`name-held`), and one a client keeps while the machine
//! reloads its resolver (`names-reloaded`) -- and an address given back
//! free again (`dhcp-given-back`), each read from its line and asked from
//! the namespace of the prober's wire on the network it names.

use std::net::Ipv4Addr;

use super::dhcp::{
    Runner, Waiter, asked_again, client, given_back, given_within, lease_of, leased, left_nothing,
    name_refused,
};
use super::hardware::Card;
use super::{Prober, Stand};
use crate::answer::{Answer, value};

/// The name [`Card::GivingBack`] asks for with its lease: one no claim of a
/// name asks about.
const GIVING_BACK: &str = "atomos-given-back";

/// Whether an address given back on the network in `namespace` is free
/// again: a client of [`Card::GivingBack`]'s address, made afresh, is
/// leased one, gives it back as a client in BOUND does -- by unicast from
/// the address to the server that handed it -- and the server, asked for
/// the very address by a discovery alone, offers it ([`given_back`]); the
/// client is taken away whatever came of it. Where it held, the address
/// and its server are its raw answer; a client handed no address is not
/// asked.
fn freed(namespace: &str, runner: Runner<'_>) -> Answer {
    let hardware = Card::GivingBack.written();
    let (client, made) = client(namespace, &hardware, runner);
    let (address, server) = match made.and_then(|()| lease_of(&client, GIVING_BACK, runner)) {
        Ok(lease) => lease,
        Err(why) => {
            left_nothing(namespace, &client, runner);
            return Answer::Failed(format!("not asked: {why}"));
        }
    };
    match given_back(namespace, (&client, &hardware), (address, server), runner) {
        Ok(unanswered) => Answer::Ok(value(format!(
            "{address}, given back to {server}, is offered again{}",
            asked_again(unanswered)
        ))),
        Err(why) => Answer::Failed(why),
    }
}

/// Whether a client asking DHCP for `name` -- its first label -- on the
/// network in `namespace`, whose resolver is at `resolver`, from the
/// hardware address `asking`, is given it: the resolver answers `name` with
/// its address within [`NAMED_WITHIN`](super::dhcp::NAMED_WITHIN). The
/// lease is kept, and the client with it: the machine reloads its resolver
/// after and asks it the name again (`reloaded` on its line). The claim
/// asked again takes the client away and makes it afresh, from the same
/// address, which Kea hands the lease it holds.
fn name_kept(
    (namespace, resolver): (&str, Ipv4Addr),
    name: &str,
    asking: &str,
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Answer {
    let label = name.split('.').next().unwrap_or(name);
    let (client, made) = client(namespace, asking, runner);
    let own = match made.and_then(|()| leased(&client, label, runner)) {
        Ok(own) => own,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    match given_within(
        (namespace, resolver),
        (name, own, "the client that asked for it"),
        (runner, wait),
    ) {
        Ok(()) => Answer::Measured(format!("{name} is answered with {own}, which keeps it")),
        Err(answer) => answer,
    }
}

impl Prober {
    /// The answer to a name's claim -- `name-refused`, `name-held` or
    /// `names-reloaded` -- or to `dhcp-given-back`, read from its `kind` and
    /// `fields` and asked on its network as a client the machine hands
    /// addresses to there, by `doing`: or none where they are none of its
    /// lines.
    pub(super) fn name_asked(
        &self,
        kind: &str,
        fields: &[&str],
        doing: (Runner<'_>, Waiter<'_>),
    ) -> Option<Answer> {
        Some(match (kind, fields) {
            ("name-refused", [network, name, asking]) => {
                self.as_a_client(network, |at| name_refused(at, name, &[asking], doing))
            }
            ("name-held", [network, name, first, then]) => {
                self.as_a_client(network, |at| name_refused(at, name, &[first, then], doing))
            }
            ("names-reloaded", [network, name, asking]) => {
                self.as_a_client(network, |at| name_kept(at, name, asking, doing))
            }
            ("dhcp-given-back", [network]) => {
                self.as_a_client(network, |(namespace, _)| freed(namespace, doing.0))
            }
            _ => return None,
        })
    }

    /// What `ask` answers, asked on `network` as a client the machine hands
    /// addresses to there: from the namespace of the prober's wire on it,
    /// of the resolver the network names.
    pub(super) fn as_a_client(
        &self,
        network: &str,
        ask: impl FnOnce((&str, Ipv4Addr)) -> Answer,
    ) -> Answer {
        match self.approach(network, network) {
            Ok((side, resolver)) if side.stand == Stand::Client => ask((&side.namespace, resolver)),
            Ok(_) => Answer::Failed(format!(
                "not asked: the machine hands the prober no address on {network}"
            )),
            Err(why) => Answer::Failed(format!("not asked: {why}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::name_kept;
    use crate::answer::{Answer, value};
    use crate::probe::dhcp::ASKED_EVERY;
    use crate::probe::dhcp::tests::World;

    const KEEPING: &str = "02:00:00:00:4e:06";

    /// What `name_kept` says of `world`, and the pauses it took.
    fn kept_in(world: &World) -> (Answer, Vec<std::time::Duration>) {
        let waited = std::cell::RefCell::new(Vec::new());
        let answer = name_kept(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            "atomos-reloaded.lan.example.org",
            KEEPING,
            (&|argv: &[&str]| world.run(argv), &|pause| {
                waited.borrow_mut().push(pause);
            }),
        );
        (answer, waited.into_inner())
    }

    #[test]
    fn a_name_kept_is_given_to_the_client_that_asked_and_its_lease_is_not_given_back() {
        // Requirement: networks:lease_names_reloaded (decision 0076) -- the
        // prober's half: a client of its own address asks for the label,
        // holds once the router answers the name with its address, and
        // keeps the lease for the machine's reload after.
        // Technique: a stand-in router that names the lease on the second
        // question. Oracle: docs/boot/testd.md, `names-reloaded`.
        let world = World::new(vec![vec![], vec!["192.0.2.155"]]);
        let (answer, waited) = kept_in(&world);
        assert_eq!(
            answer,
            Answer::Measured(
                "atomos-reloaded.lan.example.org is answered with 192.0.2.155, which keeps it"
                    .to_owned()
            )
        );
        assert_eq!(waited, [ASKED_EVERY]);
        let bound = format!("{}/bound", super::super::RUN);
        assert_eq!(
            world.asked(),
            [
                "ip -n probe1-ask020000004e06 link del wire".to_owned(),
                "ip netns del probe1-ask020000004e06".to_owned(),
                "ip -n probe1 link del ask020000004e06".to_owned(),
                "ip netns add probe1-ask020000004e06".to_owned(),
                format!(
                    "ip -n probe1 link add link wire name ask020000004e06 address {KEEPING} type macvlan mode bridge"
                ),
                "ip -n probe1 link set ask020000004e06 netns probe1-ask020000004e06".to_owned(),
                "ip -n probe1-ask020000004e06 link set ask020000004e06 name wire".to_owned(),
                "ip -n probe1-ask020000004e06 link set wire up".to_owned(),
                format!(
                    "ip netns exec probe1-ask020000004e06 busybox udhcpc -i wire -n -q -f -a450 -A 10 -t 3 -T 2 -x hostname:atomos-reloaded -s {bound}"
                ),
                "ip -n probe1-ask020000004e06 -4 -o address show dev wire".to_owned(),
                "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 atomos-reloaded.lan.example.org A"
                    .to_owned(),
                "ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 atomos-reloaded.lan.example.org A"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn a_name_kept_that_is_never_given_or_a_client_not_leased_is_said_so() {
        // Requirement: networks:lease_names_reloaded -- a client the router
        // never names fails the prober's half, and one handed no address is
        // not asked. Technique: stand-ins that never answer the name, and
        // that refuse the DHCP client. Oracle: docs/boot/testd.md.
        let world = World::new(vec![vec!["192.0.2.80"]]);
        let (answer, waited) = kept_in(&world);
        assert_eq!(
            answer,
            Answer::Failed(
                "atomos-reloaded.lan.example.org is not given to the client that asked for it, \
                 at 192.0.2.155, within 15 s: 192.0.2.1 answers 192.0.2.80"
                    .to_owned()
            )
        );
        assert_eq!(waited.len(), 15);
        let mut world = World::new(vec![vec![]]);
        world.refusing = Some("udhcpc -i wire");
        let (answer, waited) = kept_in(&world);
        assert!(
            matches!(&answer, Answer::Failed(why) if why.starts_with("not asked: ip netns exec probe1-ask020000004e06")),
            "{answer:?}"
        );
        assert!(waited.is_empty(), "{waited:?}");
    }

    /// Verifies: `dhcp-given-back` held after asks nothing answered says
    /// how many went unanswered and were asked again. Technique: one and
    /// two such asks before the address. Oracle: docs/boot/testd.md, the
    /// kind's line.
    #[test]
    fn an_address_given_back_offered_after_unanswered_asks_says_them() {
        let asked = |world: &World| super::freed("probe1", &|argv: &[&str]| world.run(argv));
        for (said, again) in [
            (
                "offered unanswered 192.0.2.151\n",
                "an ask for an address given back went unanswered and was asked again",
            ),
            (
                "offered unanswered unanswered 192.0.2.151\n",
                "2 asks for an address given back went unanswered and were asked again",
            ),
        ] {
            let mut world = World::new(Vec::new());
            world.giving_back = Some(said);
            assert_eq!(
                asked(&world),
                Answer::Ok(value(format!(
                    "192.0.2.151, given back to 192.0.2.1, is offered again; {again}"
                )))
            );
        }
    }

    /// Verifies: `dhcp-given-back` -- a client is leased an address, gives it
    /// back to the server that handed it, and the server offers it again to
    /// a discovery asking for it; the client taken away whatever came of it.
    /// Technique: partition -- offered again, another address offered in
    /// its place, nothing offered, a client handed no address. Oracle: RFC
    /// 2131, 4.4.6, and docs/boot/testd.md, the kind's line.
    #[test]
    fn an_address_given_back_holds_where_it_is_offered_again_and_fails_where_it_is_not() {
        let program = crate::probe::itself().expect("the test's own program");
        let bound = format!("{}/bound", crate::probe::RUN);
        let asked = |world: &World| super::freed("probe1", &|argv: &[&str]| world.run(argv));
        let world = World::new(Vec::new());
        assert_eq!(
            asked(&world),
            Answer::Ok(value(
                "192.0.2.151, given back to 192.0.2.1, is offered again"
            ))
        );
        let taken_away = [
            "ip -n probe1-ask02000000a902 link del wire".to_owned(),
            "ip netns del probe1-ask02000000a902".to_owned(),
            "ip -n probe1 link del ask02000000a902".to_owned(),
        ];
        let expected: Vec<String> = taken_away
            .iter()
            .cloned()
            .chain([
                "ip netns add probe1-ask02000000a902".to_owned(),
                "ip -n probe1 link add link wire name ask02000000a902 address 02:00:00:00:a9:02 \
                 type macvlan mode bridge"
                    .to_owned(),
                "ip -n probe1 link set ask02000000a902 netns probe1-ask02000000a902".to_owned(),
                "ip -n probe1-ask02000000a902 link set ask02000000a902 name wire".to_owned(),
                "ip -n probe1-ask02000000a902 link set wire up".to_owned(),
                format!(
                    "ip netns exec probe1-ask02000000a902 busybox udhcpc -i wire -n -q -f -a450 \
                     -A 10 -t 3 -T 2 -x hostname:atomos-given-back -s {bound}"
                ),
                "ip -n probe1-ask02000000a902 -4 -o address show dev wire".to_owned(),
                format!(
                    "ip netns exec probe1-ask02000000a902 {program} give-back 02:00:00:00:a9:02 \
                     192.0.2.151 192.0.2.1"
                ),
            ])
            .chain(taken_away.iter().cloned())
            .collect();
        assert_eq!(world.asked(), expected);
        // Another address offered in its place, or none: the release was
        // not heard, or not acted on.
        for (said, why) in [
            (
                "offered 192.0.2.160\n",
                "02:00:00:00:a9:02 gave 192.0.2.151 back to 192.0.2.1, which offered \
                 192.0.2.160 in its place",
            ),
            (
                "offered 192.0.2.160 192.0.2.161 192.0.2.162\n",
                "02:00:00:00:a9:02 gave 192.0.2.151 back to 192.0.2.1, which offered \
                 192.0.2.160, 192.0.2.161, 192.0.2.162 in its place",
            ),
            (
                "offered unanswered unanswered unanswered\n",
                "02:00:00:00:a9:02 gave 192.0.2.151 back to 192.0.2.1, which offered nothing \
                 for it",
            ),
            (
                "offered unanswered 192.0.2.160\n",
                "02:00:00:00:a9:02 gave 192.0.2.151 back to 192.0.2.1, which offered nothing, \
                 192.0.2.160 in its place",
            ),
        ] {
            let mut world = World::new(Vec::new());
            world.giving_back = Some(said);
            assert_eq!(asked(&world), Answer::Failed(why.to_owned()));
        }
        // Another address first, then the one given back: the race of a
        // server that answered before it handled the release, asked again.
        let mut world = World::new(Vec::new());
        world.giving_back = Some("offered 192.0.2.160 192.0.2.151\n");
        assert_eq!(
            asked(&world),
            Answer::Ok(value(
                "192.0.2.151, given back to 192.0.2.1, is offered again"
            ))
        );
        // Handed no address: not asked, and the client taken away.
        let mut world = World::new(Vec::new());
        world.refusing = Some("udhcpc -i wire");
        assert!(
            matches!(
                &asked(&world),
                Answer::Failed(why) if why.starts_with("not asked: ip netns exec probe1-ask02000000a902")
            ),
            "{:?}",
            world.asked()
        );
        assert_eq!(world.asked()[world.asked().len() - 3..], taken_away);
        assert!(
            !world
                .asked()
                .iter()
                .any(|line| line.contains(" give-back ")),
            "nothing given back: {:?}",
            world.asked()
        );
    }

    #[test]
    fn each_name_s_claim_is_read_by_its_kind_and_asked_as_its_line_says() {
        // Requirement: networks:lease_name_never_given, lease_name_held and
        // lease_names_reloaded (decision 0076) -- each name's claim, as the
        // claims file writes it, asked by the probe its kind names, from the
        // hardware addresses its fields name. Technique: a claims file read
        // by the daemon's own reader, each claim asked of a stand-in router
        // that names the leases as the claim wants; a line of another shape.
        // Oracle: docs/boot/testd.md, the three kinds' lines.
        use super::super::Wire;
        use super::super::layout::{networks, plan};
        use super::super::tests::{ROUTER, standing};

        let wire = Wire {
            network: "private".to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let networks = networks(ROUTER).expect("read");
        let mut prober = standing(plan(&networks, &[wire], &[]).expect("planned"));
        prober.targets.insert(
            "private".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        let (claims, unread) = crate::claim::read(
            "networks:lease_name_never_given/private\t3\tnetworks.dhcp:4\tname-refused\tprivate\t\
             wpad.example.org\t02:00:00:00:4e:02\n\
             networks:lease_name_held/private\t3\tnetworks.dhcp:4\tname-held\tprivate\t\
             atomos-prober.example.org\t02:00:00:00:4e:01\t02:00:00:00:4e:02\n\
             networks:lease_names_reloaded/private\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\t02:00:00:00:4e:06\n\
             networks:lease_names_reloaded/short\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\n",
        );
        assert!(unread.is_empty(), "{unread:?}");
        // An address given back, asked on its network as a client there;
        // a line of another shape is none of these.
        let world = World::new(Vec::new());
        let doing: (super::Runner<'_>, super::Waiter<'_>) =
            (&|argv: &[&str]| world.run(argv), &|_| {});
        assert_eq!(
            prober.name_asked("dhcp-given-back", &["private"], doing),
            Some(Answer::Ok(value(
                "192.0.2.151, given back to 192.0.2.1, is offered again"
            )))
        );
        assert!(
            world
                .asked()
                .iter()
                .any(|line| line.starts_with("ip netns add probe0-ask02000000a902")),
            "{:?}",
            world.asked()
        );
        assert_eq!(
            prober.name_asked("dhcp-given-back", &["private", "lan"], doing),
            None
        );
        // What the router's resolver answers each claim's questions with, in
        // turn, and what the claim comes to.
        let worlds: [(Vec<Vec<&'static str>>, Option<Answer>); 4] = [
            (
                vec![vec![]],
                Some(Answer::Ok(value(
                    "wpad.example.org is answered with nothing",
                ))),
            ),
            (
                vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]],
                Some(Answer::Ok(value(
                    "atomos-prober.example.org is answered with 192.0.2.150",
                ))),
            ),
            (
                vec![vec![], vec!["192.0.2.155"]],
                Some(Answer::Measured(
                    "atomos-reloaded.example.org is answered with 192.0.2.155, which keeps it"
                        .to_owned(),
                )),
            ),
            (Vec::new(), None),
        ];
        for (claim, (answers, expected)) in claims.iter().zip(worlds) {
            let world = World::new(answers);
            let fields: Vec<&str> = claim.fields.iter().map(String::as_str).collect();
            let answer = prober.name_asked(
                &claim.kind,
                &fields,
                (&|argv: &[&str]| world.run(argv), &|_| {}),
            );
            assert_eq!(answer, expected, "{}", claim.id);
            // Each asked from the hardware addresses its line names, the
            // last of them asking.
            let asking = claim
                .fields
                .last()
                .map_or_else(String::new, |mac| mac.replace(':', ""));
            assert_eq!(
                world
                    .asked()
                    .iter()
                    .any(|line| line.contains(&format!("ip netns add probe0-ask{asking}"))),
                expected.is_some(),
                "{}: {:?}",
                claim.id,
                world.asked()
            );
        }
    }
}
