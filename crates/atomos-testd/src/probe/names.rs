// SPDX-License-Identifier: Apache-2.0

//! A name's claims, asked as a client the machine hands addresses to: a
//! name the router never gives (`name-refused`), one the first client to
//! ask for it holds (`name-held`), and one a client keeps while the machine
//! reloads its resolver (`names-reloaded`) -- each read from its line and
//! asked from the namespace of the prober's wire on the network it names.
//! A name not given is judged once the router named a witness's lease after
//! it ([`name_refused`]).

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_dns::name::Name;
use atomos_test_world::claim::Check;

use super::dhcp::{Client, Runner, Waiter, client, given_back, handed_under, leased};
use super::hardware;
use super::lookup::dug;
use super::unleased::Unleased;
use super::{Prober, Stand};
use crate::answer::{Answer, value};

/// How long the router takes at most to give a lease its name, or to
/// refuse it: the service that names the leases (`atomos-lease-names`)
/// follows every line Kea adds to its file and tells the resolver what
/// changed, and tells it everything again once the resolver reloaded --
/// and the rest is room. A refusal is judged before, once the router named
/// the witness's lease ([`witnessed`]); this is its bound.
const NAMED_WITHIN: Duration = Duration::from_secs(15);

/// How often the router's resolver is asked whether a name is given yet.
const ASKED_EVERY: Duration = Duration::from_secs(1);

/// The first label of the name the witness asks for ([`witnessed`]), the
/// rest the ask's own ([`witness_label`]): a label the router gives any
/// client that asks for it -- none it refuses, publishes or reserves -- and
/// which sorts after every label a claim asks for under the lease's domain
/// (`zz`), as the service that names the leases tells the resolver a
/// round's records in the names' order. A name that does not sort before
/// the witness's -- one of another domain among them -- is judged at the
/// bound ([`refused_to`]).
const WITNESS: &str = "zz-witness";

/// The label the witness of one ask of a name asks for: [`WITNESS`] and
/// twelve hexadecimal digits of the kernel's randomness, drawn the one way
/// (`atomos_syscall_process::random`), so that no record the resolver still
/// holds of a witness before -- of an ask whose lease was never given back,
/// of this daemon or of one before it -- is taken for this ask's; why not,
/// where the kernel gave none.
fn witness_label() -> Result<String, String> {
    let mut drawn = [0; 6];
    atomos_syscall_process::random::fill(&mut drawn)
        .map_err(|error| format!("the kernel's randomness: {}", atomos_error::said(&error)))?;
    Ok(format!("{WITNESS}-{}", atomos_hexadecimal::encode(drawn)))
}

/// The addresses the resolver at `resolver` answers `name` with, asked from
/// `namespace`: none, where it says the name is nobody's.
fn answered_with(
    namespace: &str,
    resolver: Ipv4Addr,
    name: &str,
    runner: Runner<'_>,
) -> Result<Vec<Ipv4Addr>, String> {
    let at = format!("@{resolver}");
    let said = runner(&[
        "ip", "netns", "exec", namespace, "dig", "+time=2", "+tries=2", &at, name, "A",
    ])?;
    dug(&said)
        .map(|answer| answer.addresses)
        .ok_or_else(|| format!("the resolver at {resolver} did not answer {name}"))
}

/// Addresses, as a person reads them.
fn listed(addresses: &[Ipv4Addr]) -> String {
    if addresses.is_empty() {
        return "nothing".to_owned();
    }
    let listed: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    listed.join(", ")
}

/// Whether a client asking DHCP for `name` -- its first label -- on the
/// network in `namespace`, whose resolver is at `resolver`, from the last
/// of `asking`'s hardware addresses, is not given it; where there are two,
/// after a client of the first asked for it first, which keeps it. Judged
/// once the router named the lease of the prober's witness, which asks for
/// the label `witness` after that client ([`witnessed`]), or
/// [`NAMED_WITHIN`] after that client asked where there is no witness --
/// `witness` the reason there is none. Every client of the prober's that
/// asked gives its lease back after, whatever was answered.
pub(super) fn name_refused(
    (namespace, resolver): (&str, Ipv4Addr),
    (name, witness): (&str, Result<String, String>),
    asking: &[&str],
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Answer {
    let label = name.split('.').next().unwrap_or(name);
    let mut asked = Vec::new();
    let answer = refused_to(
        (namespace, resolver),
        (name, label, witness),
        asking,
        (runner, wait),
        &mut asked,
    );
    for (client, label) in &asked {
        given_back(namespace, client, label, runner);
    }
    answer
}

/// [`name_refused`]'s asking, each client it made put in `asked` with the
/// label it asked for.
fn refused_to(
    (namespace, resolver): (&str, Ipv4Addr),
    (name, label, witness): (&str, &str, Result<String, String>),
    asking: &[&str],
    (runner, wait): (Runner<'_>, Waiter<'_>),
    asked: &mut Vec<(Client, String)>,
) -> Answer {
    let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
    // A client handed no address asks no name: not asked, and no answer or
    // a refusal where that was the machine's.
    let unleased = |why: Unleased| why.answered(|why| format!("not asked: {why}"));
    let mut ask = |hardware: &str, label: &str| {
        let (client, made) = client(namespace, hardware, runner);
        let leased = made
            .map_err(Unleased::Unasked)
            .and_then(|()| handed_under(&client, label, runner));
        asked.push((client, label.to_owned()));
        leased
    };
    let (holding, [last]) = asking.split_at(asking.len().saturating_sub(1)) else {
        return unasked(format!("{asking:?} is no hardware address to ask from"));
    };
    // The first client, where the name is to be held, given it.
    let mut first = None;
    if let [holding] = holding {
        let own = match ask(holding, label) {
            Ok((own, _)) => own,
            Err(why) => return unleased(why),
        };
        let given = given_within(
            (namespace, resolver),
            (name, own, "the first client to ask for it"),
            (runner, wait),
        );
        if let Err(answer) = given {
            return answer;
        }
        first = Some(own);
    }
    // The client that asks for it then, and its witness after it: the
    // witness's name its label under the domain its lease named -- one that
    // sorts before it in the order the router tells their records, or no
    // witness at all.
    let own = match ask(last, label) {
        Ok((own, _)) => own,
        Err(why) => return unleased(why),
    };
    let named = witness.and_then(|drawn| {
        let card = hardware::read(last)
            .map(|client| crate::ingress::hex(hardware::witness(client)))
            .ok_or_else(|| format!("{last} is no hardware address to derive one from"))?;
        let (address, domain) = ask(&card, &drawn).map_err(String::from)?;
        let domain = domain.ok_or_else(|| format!("its lease of {address} named no domain"))?;
        let called = format!("{drawn}.{domain}");
        let sorted = |text: &str| {
            text.parse::<Name>()
                .map_err(|error| format!("{text} is no name: {}", atomos_error::said(&error)))
        };
        if sorted(name)? >= sorted(&called)? {
            return Err(format!("{name} does not sort before its name, {called}"));
        }
        Ok((address, called))
    });
    let when = match witnessed((namespace, resolver), named, (runner, wait)) {
        Ok(when) => when,
        Err(why) => return unasked(why),
    };
    let addresses = match answered_with(namespace, resolver, name, runner) {
        Ok(addresses) => addresses,
        Err(why) => return unasked(why),
    };
    match first {
        Some(first) if addresses == [first] => Answer::Ok(value(format!(
            "{name} is answered with {}, {when}",
            listed(&addresses)
        ))),
        Some(first) => Answer::Failed(format!(
            "{name} is answered with {}, and not with {first} alone: the client that asked \
             for it first keeps it while its lease lasts, and {own} asked second; {when}",
            listed(&addresses)
        )),
        None if !addresses.contains(&own) => Answer::Ok(value(format!(
            "{name} is answered with {}, {when}",
            listed(&addresses)
        ))),
        None => Answer::Failed(format!(
            "{name} is given to a client that asked for it, at {own}: {resolver} answers {}; \
             {when}",
            listed(&addresses)
        )),
    }
}

/// Until the router named the lease of the witness, `named` -- the client
/// of the prober's that asked for a name of its own after the client whose
/// name is judged: its address, and the name it is to be answered by with
/// that address -- asked of the resolver at `resolver` from `namespace`
/// every [`ASKED_EVERY`], [`NAMED_WITHIN`] at the most; that bound alone
/// where there is no witness, `named` the reason. When the name is asked,
/// as the answer says it; the error: the resolver not answering.
///
/// The router's naming of the witness is the event a refusal is judged at.
/// The service that names the leases follows Kea's file round by round,
/// each round taking in, in their order, the lines Kea added since the
/// round before, and tells the resolver a round's names in one telling
/// (`atomos_lease_names::sink::tell`): the names it takes back, in one
/// `local_datas_remove`, then the records of every name it gives or gives
/// anew, in one `local_datas`, in the names' order (`atomos_dns`'s
/// [`Name`] order, label by label from the root). The witness's lease is a
/// line after the asking client's, which Kea wrote before it answered that
/// client. So the round that named the witness, or one before it, took in
/// the asking client's lease and decided the name it asked for -- and a
/// name that round gave it, or took from the client that held it, was told
/// the resolver before the witness's, which sorts after it ([`refused_to`]
/// asks a witness only of a name that sorts before its).
fn witnessed(
    (namespace, resolver): (&str, Ipv4Addr),
    named: Result<(Ipv4Addr, String), String>,
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Result<String, String> {
    let bound = NAMED_WITHIN.as_secs();
    let (own, name) = match named {
        Ok(named) => named,
        Err(why) => {
            wait(NAMED_WITHIN);
            return Ok(format!(
                "asked {bound} s after its client asked, with no witness: {why}"
            ));
        }
    };
    for _ in 0..bound / ASKED_EVERY.as_secs() {
        if answered_with(namespace, resolver, &name, runner)?.contains(&own) {
            return Ok(format!("asked once the router named the witness {name}"));
        }
        wait(ASKED_EVERY);
    }
    Ok(format!(
        "asked {bound} s after its client asked, the router not naming the witness {name} at \
         {own}"
    ))
}

/// Wait until the resolver at `resolver`, asked from `namespace` once
/// every [`ASKED_EVERY`], answers `name` with `own`, the address of `who`:
/// within [`NAMED_WITHIN`], or the claim's answer, which says why not.
fn given_within(
    (namespace, resolver): (&str, Ipv4Addr),
    (name, own, who): (&str, Ipv4Addr, &str),
    (runner, wait): (Runner<'_>, Waiter<'_>),
) -> Result<(), Answer> {
    let mut tries = NAMED_WITHIN.as_secs() / ASKED_EVERY.as_secs();
    loop {
        let addresses = answered_with(namespace, resolver, name, runner)
            .map_err(|why| Answer::Unasked(format!("not asked: {why}")))?;
        if addresses.contains(&own) {
            return Ok(());
        }
        if tries == 0 {
            return Err(Answer::Failed(format!(
                "{name} is not given to {who}, at {own}, within {} s: {resolver} answers {}",
                NAMED_WITHIN.as_secs(),
                listed(&addresses)
            )));
        }
        tries -= 1;
        wait(ASKED_EVERY);
    }
}

/// Whether a client asking DHCP for `name` -- its first label -- on the
/// network in `namespace`, whose resolver is at `resolver`, from the
/// hardware address `asking`, is given it: the resolver answers `name` with
/// its address within [`NAMED_WITHIN`]. The lease is kept, and the client
/// with it: the machine reloads its resolver after and asks it the name
/// again (`reloaded` on its line). The claim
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
    /// the one that asks after -- a name not given judged once the router
    /// named a witness of this ask's own ([`witness_label`],
    /// [`name_refused`]). None where `check` is no name's claim.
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
                self.as_a_client(network, |at| {
                    name_refused(at, (name.as_str(), witness_label()), &asking, doing)
                })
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
pub(super) mod tests {
    use std::fmt::Write as _;

    use atomos_test_world::claim::Check;

    use super::{ASKED_EVERY, NAMED_WITHIN, name_kept, name_refused};
    use crate::answer::{Answer, Said, value};

    /// What `dig` prints of an answer of `addresses` for `name` -- none,
    /// and the name is nobody's.
    fn dug_out(name: &str, addresses: &[&str]) -> String {
        let status = if addresses.is_empty() {
            "NXDOMAIN"
        } else {
            "NOERROR"
        };
        let mut out = format!(
            ";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 1\n;; flags: qr rd ra;\n"
        );
        if !addresses.is_empty() {
            out.push_str(";; ANSWER SECTION:\n");
            for address in addresses {
                let _ = writeln!(out, "{name}.\t300\tIN\tA\t{address}");
            }
        }
        out
    }

    /// A stand-in for what the prober runs, as the router of `192.0.2.0/24`
    /// answers it: each client of the prober's handed `.150` and on, by the
    /// last byte of its hardware address, and the domain `lan.example.org`;
    /// the resolver answering a claim's name by `answers` -- each time
    /// asked, what it answers -- and a witness's name by `witnessing`, the
    /// same way; and nothing there to take away before a client is made.
    /// What it was asked, in order.
    pub(in crate::probe) struct World {
        asked: std::cell::RefCell<Vec<String>>,
        answers: Vec<Vec<&'static str>>,
        witnessing: Vec<Vec<&'static str>>,
        pub(in crate::probe) refusing: Option<&'static str>,
    }

    impl World {
        /// The world whose resolver answers a claim's name by `answers`,
        /// and names the witness at once, nothing asked of it yet and
        /// nothing refused: the prober's other tests stand on it too.
        pub(in crate::probe) fn new(answers: Vec<Vec<&'static str>>) -> Self {
            Self {
                asked: std::cell::RefCell::new(Vec::new()),
                answers,
                witnessing: vec![vec![WITNESSED]],
                refusing: None,
            }
        }

        /// What the world answers the command `argv`, which it keeps as
        /// asked: the runner the prober's tests hand the prober in place
        /// of a shell's.
        pub(in crate::probe) fn run(&self, argv: &[&str]) -> Result<String, String> {
            let line = argv.join(" ");
            self.asked.borrow_mut().push(line.clone());
            if self.refusing.is_some_and(|refused| line.contains(refused)) {
                return Err(format!("{line}: refused"));
            }
            match argv {
                ["ip", "netns", "del", ..] | ["ip", "-n", _, "link", "del", ..] => {
                    Err("Cannot find device".to_owned())
                }
                ["ip", "-n", namespace, .., "address", "show", "dev", card] => {
                    // The client of hardware address `...:4e:01` -- its
                    // namespace named by it -- at .150, and on.
                    let last =
                        u8::from_str_radix(&namespace[namespace.len() - 2..], 16).unwrap_or(1);
                    let at = 149 + u16::from(last);
                    Ok(format!(
                        "5: {card}    inet 192.0.2.{at}/24 brd 192.0.2.255 scope global {card}\n"
                    ))
                }
                _ if argv.contains(&"udhcpc") => {
                    Ok("server 192.0.2.1\ndomain lan.example.org\n".to_owned())
                }
                [.., "dig", _, _, _, name, "A"] => {
                    let (by, witness) = if name.starts_with(super::WITNESS) {
                        (&self.witnessing, true)
                    } else {
                        (&self.answers, false)
                    };
                    let asked = self
                        .asked
                        .borrow()
                        .iter()
                        .filter(|line| {
                            line.contains(" dig ") && line.contains(super::WITNESS) == witness
                        })
                        .count();
                    let answered = by.get(asked - 1).or(by.last()).cloned().unwrap_or_default();
                    Ok(dug_out(name, &answered))
                }
                _ => Ok(String::new()),
            }
        }

        /// Every command it was asked, in order, for a test to hold to
        /// what the prober should have run.
        pub(in crate::probe) fn asked(&self) -> Vec<String> {
            self.asked.borrow().clone()
        }
    }

    const FIRST: &str = "02:00:00:00:4e:01";
    const SECOND: &str = "02:00:00:00:4e:02";

    /// Where the world hands the witness of [`SECOND`]'s asking, of
    /// `02:00:00:00:4e:12`, its address.
    const WITNESSED: &str = "192.0.2.167";

    /// The label the tests' witness asks for.
    const LABEL: &str = "zz-witness-0a1b2c3d4e5f";

    /// What the tests' witness is named, under the domain the world names.
    const WITNESS_NAME: &str = "zz-witness-0a1b2c3d4e5f.lan.example.org";

    /// When a name is asked where the witness was named.
    const AT_THE_WITNESS: &str =
        "asked once the router named the witness zz-witness-0a1b2c3d4e5f.lan.example.org";

    fn asked_of(world: &World, name: &str, asking: &[&str]) -> (Answer, Vec<std::time::Duration>) {
        let waited = std::cell::RefCell::new(Vec::new());
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            (name, Ok(LABEL.to_owned())),
            asking,
            (&|argv: &[&str]| world.run(argv), &|pause| {
                waited.borrow_mut().push(pause);
            }),
        );
        (answer, waited.into_inner())
    }

    /// What the prober runs to make a client of `hardware` in `probe1`,
    /// after whatever a run before left of it is taken away.
    fn made(hardware: &str) -> Vec<String> {
        let card = format!("ask{}", hardware.replace(':', ""));
        let namespace = format!("probe1-{card}");
        [
            format!("ip -n {namespace} link del wire"),
            format!("ip netns del {namespace}"),
            format!("ip -n probe1 link del {card}"),
            format!("ip netns add {namespace}"),
            format!(
                "ip -n probe1 link add link wire name {card} address {hardware} type macvlan mode \
                 bridge"
            ),
            format!("ip -n probe1 link set {card} netns {namespace}"),
            format!("ip -n {namespace} link set {card} name wire"),
            format!("ip -n {namespace} link set wire up"),
        ]
        .to_vec()
    }

    /// What the prober runs for the client of `hardware` to ask for
    /// `label` -- giving it back where `given_back` -- and to read the
    /// address it was handed where it asked.
    fn exchanged_as(hardware: &str, label: &str, given_back: bool) -> Vec<String> {
        let card = format!("ask{}", hardware.replace(':', ""));
        let namespace = format!("probe1-{card}");
        let bound = format!("{}/bound", super::super::RUN);
        let back = if given_back { " -R" } else { "" };
        let mut out = vec![format!(
            "ip netns exec {namespace} busybox udhcpc -i wire -n -q -f -a450 -A 10{back} -t 3 -T \
             2 -x hostname:{label} -s {bound}"
        )];
        if given_back {
            out.extend([
                format!("ip -n {namespace} link del wire"),
                format!("ip netns del {namespace}"),
                format!("ip -n probe1 link del {card}"),
            ]);
        } else {
            out.push(format!("ip -n {namespace} -4 -o address show dev wire"));
        }
        out
    }

    /// What the prober runs to ask the router's resolver for `name`.
    fn dug_for(name: &str) -> String {
        format!("ip netns exec probe1 dig +time=2 +tries=2 @192.0.2.1 {name} A")
    }

    /// Verifies: M5.296 (a name judged at the router's naming of its
    /// witness). Technique: the stand-in world, the witness named at once,
    /// late, never, and none made. Oracle: [`witnessed`]'s description --
    /// the claim judged once the witness is named, and at the bound where
    /// it is not or there is none; the witness of the client's address,
    /// named under the domain its lease named.
    #[test]
    fn a_client_asking_for_a_name_nobody_may_take_is_not_given_it_and_gives_its_lease_back() {
        // Asked from a card of the second address, in a namespace of its
        // own beside the wire, after whatever a run before left is taken
        // away; its witness after it, of its address with the last byte's
        // fifth bit set, asking for a name of its own; the name asked of
        // the router once the witness is named; both leases given back,
        // both clients taken away.
        let world = World::new(vec![vec!["192.0.2.80"]]);
        let (answer, waited) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Ok(value(format!(
                "wpad.lan.example.org is answered with 192.0.2.80, {AT_THE_WITNESS}"
            )))
        );
        assert!(waited.is_empty(), "{waited:?}");
        let witness = "02:00:00:00:4e:12";
        let mut expected = made(SECOND);
        expected.extend(exchanged_as(SECOND, "wpad", false));
        expected.extend(made(witness));
        expected.extend(exchanged_as(witness, LABEL, false));
        expected.push(dug_for(WITNESS_NAME));
        expected.push(dug_for("wpad.lan.example.org"));
        expected.extend(exchanged_as(SECOND, "wpad", true));
        expected.extend(exchanged_as(witness, LABEL, true));
        assert_eq!(world.asked(), expected);
        // Given it after all: said, with the address it was given at.
        let world = World::new(vec![vec!["192.0.2.80", "192.0.2.151"]]);
        let (answer, _) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(format!(
                "wpad.lan.example.org is given to a client that asked for it, at 192.0.2.151: \
                 192.0.2.1 answers 192.0.2.80, 192.0.2.151; {AT_THE_WITNESS}"
            ))
        );
        // The witness named on the third asking -- the second answering it
        // with another address: asked again each second until then, and the
        // name asked after.
        let mut world = World::new(vec![vec![]]);
        world.witnessing = vec![vec![], vec!["192.0.2.80"], vec![WITNESSED]];
        let (answer, waited) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Ok(value(format!(
                "wpad.lan.example.org is answered with nothing, {AT_THE_WITNESS}"
            )))
        );
        assert_eq!(waited, [ASKED_EVERY, ASKED_EVERY]);
        let digs: Vec<String> = world
            .asked()
            .into_iter()
            .filter(|line| line.contains(" dig "))
            .collect();
        assert_eq!(digs.len(), 4, "{digs:?}");
        assert_eq!(digs[3], dug_for("wpad.lan.example.org"));
        // Never named: the name asked at the bound, as each second passed.
        let mut world = World::new(vec![vec![]]);
        world.witnessing = vec![vec![]];
        let (answer, waited) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Ok(value(format!(
                "wpad.lan.example.org is answered with nothing, asked 15 s after its client \
                 asked, the router not naming the witness {WITNESS_NAME} at {WITNESSED}"
            )))
        );
        assert_eq!(
            waited.iter().sum::<std::time::Duration>(),
            NAMED_WITHIN,
            "{waited:?}"
        );
    }

    /// Verifies: M5.296 (a name judged at the bound where it has no
    /// witness). Technique: partition over why there is none -- no
    /// randomness, its client not made, its lease naming no domain, its
    /// client's address none, and a name that does not sort before its.
    /// Oracle: [`witnessed`]'s description -- the bound waited out at once,
    /// the name asked after it, and the answer saying why.
    #[test]
    fn a_name_with_no_witness_is_judged_at_the_bound_and_says_why() {
        let judged = |world: &World, name: &str, asking: &str, witness| {
            let waited = std::cell::RefCell::new(Vec::new());
            let answer = name_refused(
                ("probe1", "192.0.2.1".parse().expect("an address")),
                (name, witness),
                &[asking],
                (&|argv: &[&str]| world.run(argv), &|pause| {
                    waited.borrow_mut().push(pause);
                }),
            );
            assert_eq!(waited.into_inner(), [NAMED_WITHIN], "{answer:?}");
            answer
        };
        let because = |name: &str, why: &str| {
            Answer::Ok(value(format!(
                "{name} is answered with nothing, asked 15 s after its client asked, with no \
                 witness: {why}"
            )))
        };
        let wpad = "wpad.lan.example.org";
        // The kernel gave no randomness: no witness made.
        let world = World::new(vec![vec![]]);
        let none = Err("the kernel's randomness: EIO".to_owned());
        assert_eq!(
            judged(&world, wpad, SECOND, none),
            because(wpad, "the kernel's randomness: EIO")
        );
        assert!(!world.asked().iter().any(|line| line.contains("4e12")));
        // Its client not made.
        let mut world = World::new(vec![vec![]]);
        world.refusing = Some("netns add probe1-ask020000004e12");
        assert_eq!(
            judged(&world, wpad, SECOND, Ok(LABEL.to_owned())),
            because(wpad, "ip netns add probe1-ask020000004e12: refused")
        );
        assert!(
            !world
                .asked()
                .iter()
                .any(|line| line.contains(LABEL) && line.contains(" dig "))
        );
        // Its lease naming no domain.
        let world = World::new(vec![vec![]]);
        let undomained = |argv: &[&str]| {
            if argv.contains(&"udhcpc") {
                world.run(argv)?;
                return Ok("server 192.0.2.1\n".to_owned());
            }
            world.run(argv)
        };
        let waited = std::cell::RefCell::new(Vec::new());
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            (wpad, Ok(LABEL.to_owned())),
            &[SECOND],
            (&undomained, &|pause| waited.borrow_mut().push(pause)),
        );
        assert_eq!(
            answer,
            because(wpad, &format!("its lease of {WITNESSED} named no domain"))
        );
        assert_eq!(waited.into_inner(), [NAMED_WITHIN]);
        // Its client's address none.
        let world = World::new(vec![vec![]]);
        assert_eq!(
            judged(&world, wpad, "02:00:00:00:4e", Ok(LABEL.to_owned())),
            because(
                wpad,
                "02:00:00:00:4e is no hardware address to derive one from"
            )
        );
        // A name of the domain above the witness's, which sorts after it in
        // the order the router tells their records -- label by label from
        // the root, `mail` after `lan` -- though its text sorts before.
        let world = World::new(vec![vec![]]);
        let above = "mail.example.org";
        assert_eq!(
            judged(&world, above, SECOND, Ok(LABEL.to_owned())),
            because(
                above,
                &format!("{above} does not sort before its name, {WITNESS_NAME}")
            )
        );
        // A name that does not sort before the witness's: its record could
        // be told after the witness's. The witness's lease given back all
        // the same.
        let world = World::new(vec![vec![]]);
        let late = "zzz.lan.example.org";
        assert_eq!(
            judged(&world, late, SECOND, Ok(LABEL.to_owned())),
            because(
                late,
                &format!("{late} does not sort before its name, {WITNESS_NAME}")
            )
        );
        assert!(
            world
                .asked()
                .iter()
                .any(|line| line.contains(" -R ") && line.contains(LABEL))
        );
    }

    #[test]
    fn a_name_held_is_kept_by_the_first_client_to_ask_and_not_given_to_the_second() {
        // The first client given the name, asked again each second until it
        // is -- then the second asking, its witness named, and the first
        // keeping it.
        let world = World::new(vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]]);
        let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(
            answer,
            Answer::Ok(value(format!(
                "atomos-prober.example.org is answered with 192.0.2.150, {AT_THE_WITNESS}"
            )))
        );
        assert_eq!(waited, [ASKED_EVERY]);
        let asked = world.asked();
        let given_back: Vec<&String> = asked.iter().filter(|line| line.contains(" -R ")).collect();
        assert_eq!(given_back.len(), 3, "every lease given back: {asked:?}");
        assert!(
            asked
                .iter()
                .any(|line| line.contains(&format!("name ask020000004e01 address {FIRST} ")))
        );
        assert!(
            asked
                .iter()
                .any(|line| line.contains("name ask020000004e12 address 02:00:00:00:4e:12 ")),
            "the witness of the second: {asked:?}"
        );

        // Taken by the second: said.
        let world = World::new(vec![vec!["192.0.2.150"], vec!["192.0.2.151"]]);
        let (answer, _) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(format!(
                "atomos-prober.example.org is answered with 192.0.2.151, and not with \
                 192.0.2.150 alone: the client that asked for it first keeps it while its lease \
                 lasts, and 192.0.2.151 asked second; {AT_THE_WITNESS}"
            ))
        );

        // Never given to the first: said once its time is out.
        let world = World::new(vec![vec![]]);
        let (answer, waited) = asked_of(&world, "atomos-prober.example.org", &[FIRST, SECOND]);
        assert_eq!(
            answer,
            Answer::Failed(
                "atomos-prober.example.org is not given to the first client to ask for it, at \
                 192.0.2.150, within 15 s: 192.0.2.1 answers nothing"
                    .to_owned()
            )
        );
        assert_eq!(waited.len(), 15);
    }

    #[test]
    fn a_client_not_made_or_a_resolver_not_answering_is_not_the_router_s_answer() {
        // A namespace not made: not asked, and what was made taken away.
        let mut world = World::new(vec![vec![]]);
        world.refusing = Some("netns add");
        let (answer, _) = asked_of(&world, "wpad.lan.example.org", &[SECOND]);
        assert_eq!(
            answer,
            Answer::Unasked("not asked: ip netns add probe1-ask020000004e02: refused".to_owned())
        );
        assert_eq!(
            world.asked().last().map(String::as_str),
            Some("ip -n probe1 link del ask020000004e02")
        );
        // Handed no address, for the first or the second.
        for asking in [&[FIRST, SECOND][..], &[SECOND][..]] {
            let mut world = World::new(vec![vec![]]);
            world.refusing = Some("udhcpc -i wire");
            let (answer, _) = asked_of(&world, "wpad.lan.example.org", asking);
            assert!(
                matches!(&answer, Answer::Unasked(why) if why.starts_with("not asked: ip netns exec probe1-ask")),
                "{answer:?}"
            );
        }
        // A card that shows no address.
        let mut world = World::new(vec![vec![]]);
        world.refusing = None;
        let shown = |argv: &[&str]| {
            if argv.ends_with(&["dev", "wire"]) && argv.contains(&"show") {
                return Ok(String::new());
            }
            world.run(argv)
        };
        let answer = name_refused(
            ("probe1", "192.0.2.1".parse().expect("an address")),
            ("wpad.lan.example.org", Ok(LABEL.to_owned())),
            &[SECOND],
            (&shown, &|_| {}),
        );
        assert_eq!(
            answer,
            Answer::Unasked("not asked: ask020000004e02 was handed no address".to_owned())
        );
        // The resolver not answering, at first, for the witness or at last:
        // each name it was asked, the claim's and the witness's, answered
        // until then -- the witness at once.
        for (asking, after, unanswered) in [
            (&[FIRST, SECOND][..], 0, "wpad.lan.example.org"),
            (&[FIRST, SECOND][..], 1, WITNESS_NAME),
            (&[FIRST, SECOND][..], 2, "wpad.lan.example.org"),
            (&[SECOND][..], 0, WITNESS_NAME),
            (&[SECOND][..], 1, "wpad.lan.example.org"),
        ] {
            let calls = std::cell::Cell::new(0);
            let silent = |argv: &[&str]| {
                if let [.., "dig", _, _, _, name, "A"] = argv {
                    calls.set(calls.get() + 1);
                    if calls.get() > after {
                        return Ok(
                            ";; connection timed out; no servers could be reached\n".to_owned()
                        );
                    }
                    let address = if name.starts_with(super::WITNESS) {
                        WITNESSED
                    } else {
                        "192.0.2.150"
                    };
                    return Ok(dug_out(name, &[address]));
                }
                world.run(argv)
            };
            let answer = name_refused(
                ("probe1", "192.0.2.1".parse().expect("an address")),
                ("wpad.lan.example.org", Ok(LABEL.to_owned())),
                asking,
                (&silent, &|_| {}),
            );
            assert_eq!(
                answer,
                Answer::Unasked(format!(
                    "not asked: the resolver at 192.0.2.1 did not answer {unanswered}"
                )),
                "{asking:?} {after}"
            );
        }
        // Nothing to ask from.
        let world = World::new(vec![vec![]]);
        let (answer, _) = asked_of(&world, "wpad.lan.example.org", &[]);
        assert_eq!(
            answer,
            Answer::Unasked("not asked: [] is no hardware address to ask from".to_owned())
        );
        assert_eq!(world.asked(), Vec::<String>::new());
    }

    #[test]
    fn each_ask_s_witness_asks_for_a_label_of_its_own_the_resolver_takes() {
        // Two asks: two labels, the witness's word and twelve hexadecimal
        // digits drawn -- one label of the letters, digits and hyphens a
        // name of a lease's may be, sorting after any label of a claim's
        // that does not begin `zz`.
        let (one, another) = (
            super::witness_label().expect("the kernel's randomness"),
            super::witness_label().expect("the kernel's randomness"),
        );
        assert_ne!(one, another);
        for label in [&one, &another] {
            let drawn = label
                .strip_prefix(&format!("{}-", super::WITNESS))
                .unwrap_or_else(|| panic!("{label}"));
            assert_eq!(drawn.len(), 12, "{label}");
            assert!(
                drawn
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "{label}"
            );
            assert!(label.len() <= 63, "{label}");
            for claimed in ["atomos-prober", "mail", "wpad", "localhost", "zyx"] {
                assert!(label.as_str() > claimed, "{label} {claimed}");
            }
        }
    }

    /// Verifies: M5.296 (a name's claim asked where the prober stands as
    /// a client, its witness of a label drawn for the ask). Technique:
    /// equivalence partitions of the prober's stand on the network. Oracle:
    /// not asked where it has no address there, saying why, and nothing
    /// run; asked there, judged once its witness was named.
    #[test]
    fn a_name_is_asked_for_only_where_the_machine_hands_the_prober_its_address() {
        use super::super::Wire;
        use super::super::layout::{networks, plan};
        use super::super::tests::{ROUTER, standing};

        let wire = |network: &str| Wire {
            network: network.to_owned(),
            mac: "52:54:00:00:00:01".to_owned(),
            tagged: false,
        };
        let networks = networks(ROUTER).expect("read");
        let sides = plan(&networks, &[wire("private"), wire("uplink")], &[]).expect("planned");
        let mut prober = standing(sides);
        let world = World::new(vec![vec![]]);
        let run = |argv: &[&str]| world.run(argv);
        let wait = |_: std::time::Duration| {};
        let ask = |prober: &super::Prober, network: &str| {
            prober.as_a_client(network, |at| {
                name_refused(
                    at,
                    ("wpad.lan.example.org", super::witness_label()),
                    &[SECOND],
                    (&run, &wait),
                )
            })
        };
        assert_eq!(
            ask(&prober, "dmz"),
            Answer::Unasked("not asked: no wire is on dmz".to_owned())
        );
        assert_eq!(
            ask(&prober, "private"),
            Answer::Unasked("not asked: the machine's address on private is not known".to_owned())
        );
        prober.targets.insert(
            "private".to_owned(),
            "192.168.10.1".parse().expect("an address"),
        );
        prober.targets.insert(
            "uplink".to_owned(),
            "198.18.0.10".parse().expect("an address"),
        );
        assert_eq!(
            ask(&prober, "uplink"),
            Answer::Unasked(
                "not asked: the machine hands the prober no address on uplink".to_owned()
            )
        );
        assert_eq!(world.asked(), Vec::<String>::new());
        // Asked there, judged once its witness -- of a label drawn for the
        // ask -- was named.
        let Answer::Ok(said) = ask(&prober, "private") else {
            panic!("not held")
        };
        let said = format!("{said:?}");
        assert!(
            said.contains(
                "wpad.lan.example.org is answered with nothing, asked once the router named the \
                 witness zz-witness-"
            ),
            "{said}"
        );
        assert!(
            world.asked().contains(
                &"ip netns exec probe0 dig +time=2 +tries=2 @192.168.10.1 wpad.lan.example.org A"
                    .to_owned()
            ),
            "{:?}",
            world.asked()
        );
    }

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
        let mut prober = standing(plan(&networks, &[wire], &[]).expect("planned"));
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
        // A name refused is judged by a witness of a label drawn for the
        // ask, under the domain the world names, `lan.example.org`: at the
        // bound where the name sorts after the witness's, as `wpad` of the
        // domain above does, and once the witness is named where it sorts
        // before.
        let worlds: [(Vec<Vec<&'static str>>, &str); 3] = [
            (
                vec![vec![]],
                "held: wpad.example.org is answered with nothing, asked 15 s after its client \
                 asked, with no witness: wpad.example.org does not sort before its name, \
                 zz-witness-",
            ),
            (
                vec![vec![], vec!["192.0.2.150"], vec!["192.0.2.150"]],
                "held: atomos-prober.example.org is answered with 192.0.2.150, asked once the \
                 router named the witness zz-witness-",
            ),
            (
                vec![vec![], vec!["192.0.2.155"]],
                "Some(Measured(\"atomos-reloaded.example.org is answered with 192.0.2.155, \
                 which keeps it\"))",
            ),
        ];
        for (claim, (answers, expected)) in claims.iter().zip(worlds) {
            let world = World::new(answers);
            let answer =
                prober.name_asked(&claim.check, (&|argv: &[&str]| world.run(argv), &|_| {}));
            let said = match answer {
                Some(Answer::Ok(Said::Whole(said))) => format!("held: {said}"),
                other => format!("{other:?}"),
            };
            assert!(said.starts_with(expected), "{}: {said}", claim.id);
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
