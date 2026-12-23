// SPDX-License-Identifier: Apache-2.0

//! A name's claims, asked as a client the machine hands addresses to: a
//! name the router never gives (`name-refused`), one the first client to
//! ask for it holds (`name-held`), and one a client keeps while the machine
//! reloads its resolver (`names-reloaded`) -- each read from its line and
//! asked from the namespace of the prober's wire on the network it names.

use std::net::Ipv4Addr;

use atomos_test_world::claim::Check;

use super::dhcp::{Runner, Waiter, client, given_within, leased, name_refused};
use super::{Prober, Stand};
use crate::answer::Answer;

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
        Err(why) => return Answer::Unasked(format!("not asked: {why}")),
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
    /// `names-reloaded` -- asked on its network as a client the machine
    /// hands addresses to there, by `doing`: from the prober's own hardware
    /// addresses, the one that holds the name first, where one is to, and
    /// the one that asks after. None where `check` is no name's claim.
    pub(super) fn name_asked(
        &self,
        check: &Check,
        doing: (Runner<'_>, Waiter<'_>),
    ) -> Option<Answer> {
        Some(match check {
            Check::NameRefused {
                network,
                name,
                holder,
                asking,
            } => {
                let asking: Vec<&str> = holder.iter().chain([asking]).map(String::as_str).collect();
                self.as_a_client(network, |at| name_refused(at, name, &asking, doing))
            }
            Check::NamesReloaded {
                network,
                name,
                asking,
            } => self.as_a_client(network, |at| name_kept(at, name, asking, doing)),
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
            Ok(_) => Answer::Unasked(format!(
                "not asked: the machine hands the prober no address on {network}"
            )),
            Err(why) => Answer::Unasked(format!("not asked: {why}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_test_world::claim::Check;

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
            matches!(&answer, Answer::Unasked(why) if why.starts_with("not asked: ip netns exec probe1-ask020000004e06")),
            "{answer:?}"
        );
        assert!(waited.is_empty(), "{waited:?}");
    }

    #[test]
    fn each_name_s_claim_is_read_by_its_kind_and_asked_as_its_line_says() {
        // Requirement: networks:lease_name_never_given, lease_name_held and
        // lease_names_reloaded (decision 0076) -- each name's claim, as the
        // claims file writes it, asked by the probe its kind names, from the
        // hardware addresses its fields name. Technique: a claims file read
        // by the daemon's own reader, each claim asked of a stand-in router
        // that names the leases as the claim wants; a line of another shape
        // no claim at all.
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
        let mut prober = standing(plan(&networks, &[wire], &[], &[]).expect("planned"));
        prober.targets.insert(
            "private".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        let (claims, unread) = atomos_test_world::claim::read(
            "networks:lease_name_never_given/private\t3\tnetworks.dhcp:4\tname-refused\tprivate\t\
             wpad.example.org\t02:00:00:00:4e:02\n\
             networks:lease_name_held/private\t3\tnetworks.dhcp:4\tname-held\tprivate\t\
             atomos-prober.example.org\t02:00:00:00:4e:01\t02:00:00:00:4e:02\n\
             networks:lease_names_reloaded/private\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\t02:00:00:00:4e:06\n\
             networks:lease_names_reloaded/short\t3\tnetworks.dhcp:4\tnames-reloaded\tprivate\t\
             atomos-reloaded.example.org\n",
        );
        assert_eq!(
            unread
                .iter()
                .map(atomos_test_world::claim::Error::line)
                .collect::<Vec<_>>(),
            [4],
            "{unread:?}"
        );
        // What the router's resolver answers each claim's questions with, in
        // turn, and what the claim comes to.
        let worlds: [(Vec<Vec<&'static str>>, Answer); 3] = [
            (
                vec![vec![]],
                Answer::Ok(value("wpad.example.org is answered with nothing")),
            ),
            (
                vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]],
                Answer::Ok(value(
                    "atomos-prober.example.org is answered with 192.0.2.150",
                )),
            ),
            (
                vec![vec![], vec!["192.0.2.155"]],
                Answer::Measured(
                    "atomos-reloaded.example.org is answered with 192.0.2.155, which keeps it"
                        .to_owned(),
                ),
            ),
        ];
        for (claim, (answers, expected)) in claims.iter().zip(worlds) {
            let world = World::new(answers);
            let answer =
                prober.name_asked(&claim.check, (&|argv: &[&str]| world.run(argv), &|_| {}));
            assert_eq!(answer, Some(expected), "{}", claim.id);
            // Each asked from the hardware addresses its line names, the
            // last of them asking.
            let (Check::NameRefused { asking, .. } | Check::NamesReloaded { asking, .. }) =
                &claim.check
            else {
                panic!("{} is a name's claim", claim.id);
            };
            let asking = asking.replace(':', "");
            assert!(
                world
                    .asked()
                    .iter()
                    .any(|line| line.contains(&format!("ip netns add probe0-ask{asking}"))),
                "{}: {:?}",
                claim.id,
                world.asked()
            );
        }
    }
}
