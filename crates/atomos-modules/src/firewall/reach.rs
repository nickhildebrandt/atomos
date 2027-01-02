// SPDX-License-Identifier: Apache-2.0

//! Who reaches what, checked before the build (the owner, 2026-12-24
//! 14:34, D-20261224-1434-19): every claim the image makes of who reaches
//! it and what crosses it -- the ones its configuration implies and the
//! operator's own, which `atomos test`'s prober asks from a network --
//! answered by the ruleset the step writes, read as the kernel will load
//! it, in the one evaluation the proof runs (`atomos_ruleset::proof`,
//! `atomos_ruleset::reach`), never by a second model of the configuration.
//!
//! A claim the ruleset already answers otherwise is refused where the plan
//! is made, as the proof's findings are ([`super::proof`]), with the rule
//! that decides. Each is held to what it says, of every address a client of
//! its network may have: a claim that a conversation is reached is refused
//! where no packet of it is accepted in any state of the run-time sets; one
//! that nothing of it is reached -- a port that does not answer from a
//! network, nothing crossing from one network to another -- where some
//! packet of it is accepted from a sender no set filled at run time lists,
//! from one of the network's addresses as from all: a threat feed's screen
//! in front of an opening hides nothing. What depends on a set holding the
//! sender -- a narrowing to countries -- refutes neither: the run answers
//! it.
//!
//! The claims asked are those of a conversation from a network to the
//! machine at a port or an echo, or across it: `PortReachableFrom`,
//! `PortNotReachableFrom`, `EchoAnswered`, `RoutesFrom`, `ForwardsPort`,
//! `DoesNotRouteFrom` and `Echoed`. The answers are kept with the step
//! ([`atomos_modulekit::step::Step::answered`]), and are what `atomos diff`
//! says of each claim, so that what a change does to who reaches what is
//! told from the rules themselves: a route's crossing and its ports, an
//! echo, a narrowing.

use atomos_config::expectations::{Check, Claimed, Expectation};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{Port, Protocol};
use atomos_config::schema::networks::Network;
use atomos_modulekit::module::Error;
use atomos_modulekit::step::Answered;
use atomos_ruleset::reach::{Answer, Carrying, Question, Toward, Verdict};
use atomos_ruleset::rules::Interval;

use super::ID;
use super::proof::{prefix, sources};

/// One claim the image makes of who reaches what, with what the ruleset
/// answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reach {
    /// The claim's identifier.
    pub(super) claim: String,
    /// Whether the claim is that it is reached.
    pub(super) expected: bool,
    /// What the ruleset answers.
    pub(super) answer: Answer,
}

impl Reach {
    /// Whether the ruleset contradicts the claim: nothing of it is ever
    /// accepted where it is to be reached; or, where nothing is, some of
    /// it is accepted from a sender no set filled at run time lists -- a
    /// deny-list in front of an opening hides nothing, while an opening
    /// narrowed to a set the machine fills, a country's addresses, is the
    /// run's to answer.
    pub(super) fn contradicted(&self) -> bool {
        if self.expected {
            self.answer.verdict == Verdict::Unreached
        } else {
            self.answer.unlisted
        }
    }

    /// The answer as the plan keeps it, for whoever shows it: by the way a
    /// packet of it was accepted where one was, else by the way it was
    /// refused.
    pub(super) fn answered(&self) -> Answered {
        let answer = &self.answer;
        let way = answer.accepted.as_ref().or(answer.refused.as_ref());
        Answered {
            claim: self.claim.clone(),
            verdict: answer.verdict.word(),
            fate: way.map_or("", |way| way.decided.fate),
            by: way.map_or_default(|way| way.decided.by.to_string()),
            assumed: way.map_or_default(|way| way.assumed.clone()),
        }
    }
}

/// A claim to ask: its identifier, whether it is to be reached, and the
/// question it asks of the ruleset.
pub(super) struct Asked {
    /// The claim's identifier.
    claim: String,
    /// Whether the claim is that it is reached.
    expected: bool,
    /// What it asks.
    pub(super) question: Question,
}

/// The claims of who reaches what `config`'s image makes, in the claims'
/// order, each with its question: those of a conversation from a network
/// to the machine or across it, a step of a test of steps aside -- read
/// from the configuration's one derivation of its claims.
pub(super) fn asked(config: &Claimed) -> Vec<Asked> {
    config
        .claims()
        .iter()
        .filter(|claim| !of_a_test_s_steps(claim))
        .filter_map(|claim| {
            let (expected, question) = question(config, &claim.check)?;
            Some(Asked {
                claim: claim.id.clone(),
                expected,
                question,
            })
        })
        .collect()
}

/// The claims `asked`, each with its answer, `answers` in the same order;
/// refused where the ruleset contradicts one, each such claim said with
/// the rule that decides.
///
/// # Errors
///
/// [`Error::Unsupported`]: the ruleset contradicts a claim.
pub(super) fn held(asked: Vec<Asked>, answers: Vec<Answer>) -> Result<Vec<Reach>, Error> {
    let reaches: Vec<Reach> = asked
        .into_iter()
        .zip(answers)
        .map(|(asked, answer)| Reach {
            claim: asked.claim,
            expected: asked.expected,
            answer,
        })
        .collect();
    let contradicted: Vec<String> = reaches
        .iter()
        .filter(|reach| reach.contradicted())
        .map(said)
        .collect();
    if contradicted.is_empty() {
        return Ok(reaches);
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the ruleset this configuration makes answers {} of the image's claims of who \
             reaches what otherwise, before the build (D-20261224-1434-19):\n{}",
            contradicted.len(),
            contradicted.join("\n")
        ),
    })
}

/// Whether `claim` is a step of an operator's test of steps, asked in the
/// test's own world after the acts before it (decision 0277 §3): what the
/// machine answers there is the run's, not the ruleset's alone.
fn of_a_test_s_steps(claim: &Expectation) -> bool {
    claim.origin.field().starts_with("tests.steps.")
}

/// The question `check` asks of the ruleset, and whether it is to be
/// reached; none for a check of anything else, or of a network `config`
/// has not and no link of its names.
fn question(config: &Config, check: &Check) -> Option<(bool, Question)> {
    Some(match check {
        Check::PortReachableFrom { network, on, port } => {
            (true, to_the_machine(config, network, on, carrying(*port))?)
        }
        Check::PortNotReachableFrom { network, on, port } => {
            (false, to_the_machine(config, network, on, carrying(*port))?)
        }
        Check::EchoAnswered { network, answered } => (
            *answered,
            to_the_machine(config, network, network, Carrying::Echo)?,
        ),
        Check::RoutesFrom { from, to } => (true, across(config, from, to, Carrying::Ordinary)?),
        Check::ForwardsPort { from, to, port } => {
            (true, across(config, from, to, carrying(*port))?)
        }
        Check::DoesNotRouteFrom { from, to, port } => (
            false,
            across(config, from, to, port.map_or(Carrying::Ordinary, carrying))?,
        ),
        Check::Echoed { from, to, answered } => {
            (*answered, across(config, from, to, Carrying::Echo)?)
        }
        _ => return None,
    })
}

/// What a port carries.
fn carrying(port: Port) -> Carrying {
    match port.protocol {
        Protocol::Tcp => Carrying::Tcp(port.number),
        Protocol::Udp => Carrying::Udp(port.number),
    }
}

/// The network of `config` named `name`.
fn network<'c>(config: &'c Config, name: &str) -> Option<&'c Network> {
    config
        .networks
        .iter()
        .find(|network| network.name.value == name)
}

/// The interfaces of the network `name`.
fn interfaces(config: &Config, name: &str) -> Vec<String> {
    config
        .interfaces(name)
        .into_iter()
        .map(|device| device.name)
        .collect()
}

/// A conversation from a client on `from` to the machine's address on
/// `on`: its address on another interface where `on` is another network,
/// which the kernel tells apart from one on the interface it arrives on.
fn to_the_machine(config: &Config, from: &str, on: &str, carrying: Carrying) -> Option<Question> {
    let sources = sources(config, network(config, from)?);
    let address = network(config, on)?
        .address
        .value
        .fixed()
        .map(|fixed| Interval::of(u32::from(fixed.host()).into()));
    Some(Question {
        arriving_on: interfaces(config, from),
        toward: Toward::Machine {
            address,
            elsewhere: from != on,
        },
        sources,
        carrying,
    })
}

/// A conversation from a client on `from` to a host on `to`, across the
/// machine -- either of them a network of the machine's own, or one a link
/// between sites names of its other end, whose hosts are across the link's
/// tunnel (realuse-r12-1).
fn across(config: &Config, from: &str, to: &str, carrying: Carrying) -> Option<Question> {
    let (arriving_on, sources) = if let Some(network) = network(config, from) {
        (interfaces(config, from), sources(config, network))
    } else {
        let (link, range) = linked(config, from)?;
        (vec![link], vec![range])
    };
    let (interfaces, destinations) = if let Some(to_network) = network(config, to) {
        // A host on a network the plan gives a range or the machine an
        // address on is one of its subnet's; elsewhere, any.
        let destinations = to_network
            .range
            .as_ref()
            .map(|range| range.value.clone())
            .or_else(|| {
                to_network
                    .written_address()
                    .then(|| to_network.address.value.to_string())
            })
            .and_then(|subnet| prefix(&subnet, false))
            .map(|subnet| vec![subnet]);
        (interfaces(config, to), destinations)
    } else {
        let (link, range) = linked(config, to)?;
        (vec![link], Some(vec![range]))
    };
    Some(Question {
        arriving_on,
        toward: Toward::Across {
            interfaces,
            destinations,
        },
        sources,
        carrying,
    })
}

/// The network `name` of another site, where a link of `config`'s names
/// it of its other end: the link's tunnel, which its hosts are behind, and
/// its range.
fn linked(config: &Config, name: &str) -> Option<(String, Interval)> {
    config.links.iter().find_map(|link| {
        let carried = link
            .peer
            .carries
            .iter()
            .find(|carried| carried.network == name)?;
        Some((link.name.clone(), prefix(&carried.range, false)?))
    })
}

/// `reach`, contradicted, as the refusal says it: the claim, what it says,
/// and how the ruleset decides otherwise.
fn said(reach: &Reach) -> String {
    let (says, way) = if reach.expected {
        ("that it is reached", reach.answer.refused.as_ref())
    } else {
        (
            "that nothing of it is reached",
            reach.answer.accepted.as_ref(),
        )
    };
    way.map_or_else(
        || format!("{}, which says {says}", reach.claim),
        |way| {
            let when = if way.assumed.is_empty() {
                String::new()
            } else {
                format!(", when {}", way.assumed.join(" and "))
            };
            format!(
                "{}, which says {says}: {} -- {}{when}",
                reach.claim, way.packet, way.decided
            )
        },
    )
}

#[cfg(test)]
mod tests {
    //! The claims of real configurations of who reaches what, each answered
    //! by the ruleset the step writes, and its mutants: one that opens a
    //! network to another or closes a route is refused with the claim it
    //! contradicts and the rule that decides; what depends on a set filled
    //! at run time, and a test's steps, are the run's to answer.

    use atomos_config::expectations::Claimed;
    use atomos_config::schema::Config;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::{Asking, Legacy as _};
    use atomos_modulekit::proofs::Kept;
    use atomos_modulekit::step::Step;
    use atomos_ruleset::evaluation::{By, Decision};
    use atomos_ruleset::reach::{Answer, Verdict, Way};
    use atomos_ruleset::rules;

    use super::super::proof;
    use super::super::{Firewall, ruleset_step, step_text};
    use super::{Reach, asked, held, said};

    /// A router's project: the internet reaching in, a network of its own
    /// and a guests' network.
    const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: external\n    internet: \
                           exposed\n  - name: private\n    range: 192.168.10.0/24\n    vlan: \
                           110\n    isolation: none\n  - name: guests\n    range: \
                           192.168.30.0/24\n    vlan: 130\n";

    /// The router: `private` out to the internet, `guests` out to the web
    /// alone, SSH from `private`.
    const ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: external\n  - \
                          network: private\n    role: provider\n  \
                          - network: guests\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                          149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      to: \
                          external\n    - from: guests\n      to: external\n      ports: \
                          [tcp/443]\nusers:\n  - name: admin\n    service: false\nssh:\n  \
                          reachable_from: [private]\n  users:\n    - user: admin\n      keys:\n  \
                          \x20     - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse admin\n";

    fn configured(blocks: &str, source: &str) -> Config {
        atomos_config::recommended::on(blocks, source).expect("the configuration reads")
    }

    /// The ruleset step `config` makes, proved and held, and the ruleset
    /// it writes as a person is shown it.
    fn written(config: &Config) -> (Step, String) {
        let step = ruleset_step(
            Firewall
                .steps(config, &Generated::default())
                .expect("the ruleset is proved and its claims held"),
        );
        let text = step_text(&step);
        (step, text)
    }

    /// `text`, a ruleset shown or a mutant of one, read back.
    fn read(text: &str) -> rules::Ruleset {
        rules::read(text).unwrap_or_else(|error| panic!("{}\n{text}", atomos_error::said(&error)))
    }

    /// What `config`'s ruleset answers its claim `id`.
    fn reach(reaches: &[Reach], id: &str) -> Reach {
        reaches
            .iter()
            .find(|reach| reach.claim == id)
            .unwrap_or_else(|| panic!("{id} is asked: {reaches:#?}"))
            .clone()
    }

    /// What `text`, the ruleset `step` writes for `config` or a mutant of
    /// it, shown, is held to as planning holds it, `config` asked as a
    /// command of its own.
    fn held_alone(
        config: &Config,
        _step: &Step,
        text: &str,
    ) -> Result<Vec<Reach>, atomos_modulekit::module::Error> {
        let claimed = Claimed::new(config.clone());
        proof::proved(&Asking::new(&claimed, &Kept::new()), &read(text))
    }

    /// What `text`, the ruleset `step` writes for `config`, answers each of
    /// its claims, proved and held as planning does.
    fn answered(config: &Config, step: &Step, text: &str) -> Vec<Reach> {
        held_alone(config, step, text).expect("the ruleset is proved and its claims held")
    }

    /// Why planning refuses the mutant `text` of `config`'s ruleset.
    fn refused_by_the_plan(config: &Config, step: &Step, text: &str) -> String {
        atomos_error::said(&held_alone(config, step, text).expect_err("the mutant is refused"))
    }

    /// Why the mutant `text` of `config`'s ruleset is refused by its claims
    /// alone, the proof aside: for a mutant the proof refutes first.
    fn refused(config: &Config, _step: &Step, text: &str) -> String {
        let ruleset = read(text);
        let claims = asked(&Claimed::new(config.clone()));
        let questions: Vec<_> = claims.iter().map(|asked| asked.question.clone()).collect();
        let answers =
            atomos_ruleset::reach::answers(&ruleset, &questions).expect("the mutant is asked");
        atomos_error::said(&held(claims, answers).expect_err("the mutant is refused"))
    }

    /// Verifies: REQ-FIREWALL-218. Technique: scenario, a router's routes,
    /// its closed pairs and its way in. Oracle: specification (each claim
    /// answered as it says, by the rule that carries it or the policy that
    /// closes the rest).
    #[test]
    fn every_claim_of_a_router_is_answered_by_its_rule() {
        let config = configured(PROJECT, ROUTER);
        let (step, text) = written(&config);
        let reaches = answered(&config, &step, &text);
        assert!(
            reaches.iter().all(|reach| !reach.contradicted()),
            "{reaches:#?}"
        );
        // Out to the internet, accepted by the route's rule unless what a
        // threat feed the machine fills holds is where it goes or whence --
        // and never to what no router forwards, nor on the denylist's ports
        // (norms-r6, roadmap M5.124): reached in part.
        let out = reach(&reaches, "firewall:routes/private->external");
        assert_eq!((out.expected, out.answer.verdict), (true, Verdict::Partly));
        let accepted = out.answer.accepted.expect("accepted");
        let by = accepted.decided.by.to_string();
        assert!(
            by.contains("iifname \"private\" oifname \"external\""),
            "{by}"
        );
        assert!(
            !accepted.assumed.is_empty()
                && accepted
                    .assumed
                    .iter()
                    .all(|assumed| assumed.contains(", filled at run time, does not hold ")),
            "{accepted:#?}"
        );
        let web = reach(&reaches, "firewall:port/guests->external/tcp/443");
        assert_eq!(web.answer.verdict, Verdict::Partly);
        let closed = reach(&reaches, "firewall:closed/guests->private");
        assert_eq!(
            (closed.expected, closed.answer.verdict),
            (false, Verdict::Unreached)
        );
        assert!(
            closed
                .answer
                .refused
                .expect("dropped")
                .decided
                .to_string()
                .starts_with("dropped"),
        );
        let ssh = reaches
            .iter()
            .find(|reach| reach.claim.starts_with("ssh:") && reach.expected)
            .expect("the way in is claimed");
        assert_eq!(ssh.answer.verdict, Verdict::Reached, "{ssh:#?}");
        // Planning keeps each answer with the step, for whoever shows it.
        assert_eq!(
            step.answered,
            reaches.iter().map(Reach::answered).collect::<Vec<_>>()
        );
    }

    /// Verifies: REQ-FIREWALL-218. Technique: mutation of a real ruleset,
    /// a port opened to the internet behind the feeds' screen, where the
    /// module writes every service's opening. Oracle: specification (a deny-list
    /// hides nothing: with the feeds empty, as they are for an ordinary
    /// sender, the port answers, so the claim that it does not is refused).
    #[test]
    fn a_port_opened_behind_the_feeds_screen_is_refused_with_its_rule() {
        let config = configured(PROJECT, ROUTER);
        let (step, text) = written(&config);
        let screen = text
            .lines()
            .find(|line| {
                line.contains("ct state { new, untracked }")
                    && line.contains("ip saddr @blocked.")
                    && line.trim_end().ends_with("drop")
            })
            .unwrap_or_else(|| panic!("the input chain screens the feeds: {text}"));
        let opened = text.replacen(
            screen,
            &format!("{screen}\n\t\tiifname \"external\" tcp dport 22 accept"),
            1,
        );
        let said = refused_by_the_plan(&config, &step, &opened);
        assert!(
            said.contains("ssh:unreachable/external, which says that nothing of it is reached")
                && said.contains("(`iifname \"external\" tcp dport 22 accept`)")
                && said.contains("does not hold"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-218. Technique: mutation of a real ruleset, a
    /// forward rule that opens the guests to the private network, and the
    /// route out of the private network dropped. Oracle: specification
    /// (a claim the ruleset answers otherwise is refused before the build,
    /// with the rule that decides).
    #[test]
    fn a_mutant_that_answers_a_claim_otherwise_is_refused_with_its_rule() {
        let config = configured(PROJECT, ROUTER);
        let (step, text) = written(&config);
        let head = "type filter hook forward priority filter; policy drop;\n";
        assert!(text.contains(head), "{text}");
        let opened = text.replace(
            head,
            &format!("{head}\t\tiifname \"guests\" oifname \"private\" accept\n"),
        );
        let said = refused(&config, &step, &opened);
        assert!(
            said.contains("before the build (D-20261224-1434-19)")
                && said.contains(
                    "firewall:closed/guests->private, which says that nothing of it is reached"
                )
                && said.contains("(`iifname \"guests\" oifname \"private\" accept`)"),
            "{said}"
        );
        let closed: String = text
            .lines()
            .filter(|line| !line.contains("iifname \"private\" oifname \"external\""))
            .flat_map(|line| [line, "\n"])
            .collect();
        let said = refused(&config, &step, &closed);
        assert!(
            said.contains("firewall:routes/private->external, which says that it is reached")
                && said.contains("dropped"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-218. Technique: equivalence classes, a page the
    /// internet reaches from one country alone. Oracle: specification
    /// (decision 0092: the set of a country's addresses is filled at run
    /// time, so the narrowing depends on it and refutes no claim).
    #[test]
    fn a_narrowing_to_countries_depends_on_the_set_the_machine_fills() {
        let config = configured(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\n    address: dhcp\nservices:\n  - name: page\n    \
             package: nginx\n    command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: \
             [http/8080]\n    reachable_from: [uplink]\n    countries: [DE]\n",
        );
        let (step, text) = written(&config);
        let reaches = answered(&config, &step, &text);
        let narrowed = reaches
            .iter()
            .find(|reach| reach.claim.starts_with("services:narrowed/page/uplink/"))
            .unwrap_or_else(|| panic!("the narrowing is claimed: {reaches:#?}"))
            .clone();
        assert!(!narrowed.contradicted(), "{narrowed:#?}");
        assert_eq!(narrowed.answer.verdict, Verdict::Depends);
        let accepted = narrowed.answer.accepted.expect("accepted in some state");
        assert!(
            accepted
                .assumed
                .iter()
                .any(|assumed| assumed.contains("filled at run time, holds")),
            "{accepted:#?}"
        );
    }

    /// Verifies: REQ-FIREWALL-218. Technique: partition, a route to a
    /// network another's router hands its addresses on, known by its range
    /// alone. Oracle: specification (a host of the network is one of its
    /// range, so the route is asked toward its addresses).
    #[test]
    fn a_route_to_a_network_known_by_its_range_is_asked_of_its_hosts() {
        let config = configured(
            "domain: home.arpa\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             vlan: 110\n    isolation: none\n  - name: home\n    internet: outbound\n    \
             range: 192.168.1.0/24\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: home\n  - network: private\n    \
             role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    \
             - from: private\n      to: home\n",
        );
        let (step, text) = written(&config);
        let reaches = answered(&config, &step, &text);
        let route = reach(&reaches, "firewall:routes/private->home");
        assert!(!route.contradicted(), "{route:#?}");
        let accepted = route.answer.accepted.expect("accepted");
        assert!(accepted.packet.contains("192.168.1."), "{accepted:#?}");
    }

    /// Verifies: REQ-FIREWALL-218. Technique: partition, the same question
    /// as an operator's test of its own and as a step of a test of steps,
    /// which the ruleset answers otherwise. Oracle: specification (decision
    /// 0277 §3: a step is asked in the test's own world, after its acts, so
    /// the run answers it; a test of its own is refused before the build).
    #[test]
    fn a_test_of_its_own_is_held_and_a_step_of_a_test_is_the_run_s() {
        let plain = configured(
            PROJECT,
            &format!(
                "{ROUTER}tests:\n  - name: closed\n    port: tcp/22\n    from: private\n    \
                 holds: false\n"
            ),
        );
        let said = atomos_error::said(
            &Firewall
                .steps(&plain, &Generated::default())
                .expect_err("the ruleset reaches what the test says it does not"),
        );
        assert!(
            said.contains("tests:closed, which says that nothing of it is reached")
                && said.contains("# ssh"),
            "{said}"
        );
        let stepped = configured(
            PROJECT,
            &format!(
                "{ROUTER}tests:\n  - name: closed\n    steps:\n      - restart: ssh.service\n      \
                 - port: tcp/22\n        from: private\n        holds: false\n"
            ),
        );
        let (step, text) = written(&stepped);
        let asked: Vec<String> = answered(&stepped, &step, &text)
            .into_iter()
            .map(|reach| reach.claim)
            .collect();
        let router = configured(PROJECT, ROUTER);
        let (router_step, router_text) = written(&router);
        let without_tests: Vec<String> = answered(&router, &router_step, &router_text)
            .into_iter()
            .map(|reach| reach.claim)
            .collect();
        assert_eq!(asked, without_tests);
    }

    /// Verifies: REQ-FIREWALL-218. Technique: mutation of a real ruleset, a
    /// file included that nobody says the content of. Oracle:
    /// specification (decision 0309: what the evaluation cannot model is
    /// refused, never passed over).
    #[test]
    fn a_ruleset_that_cannot_be_asked_is_refused_with_why() {
        let config = configured(PROJECT, ROUTER);
        let (step, text) = written(&config);
        let head = "table inet atomos {\n";
        assert!(text.contains(head), "{text}");
        let said = refused_by_the_plan(
            &config,
            &step,
            &text.replacen(
                head,
                &format!(
                    "{head}\tchain nowhere {{\n\t\ttype nat hook postrouting priority srcnat; \
                     policy drop;\n\t}}\n"
                ),
                1,
            ),
        );
        assert!(
            said.contains("the ruleset this configuration makes is refused")
                && said.contains("a drop policy in a chain of type nat"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-218. Technique: boundary, a claim whose
    /// question asks of no packet, and one refused on a path that assumed
    /// what a set holds. Oracle: specification (the refusal names the
    /// claim, what it says, a packet, the rule and what was assumed).
    #[test]
    fn a_refused_claim_is_said_by_what_it_says_and_what_was_assumed() {
        let nothing = Reach {
            claim: "firewall:routes/a->b".to_owned(),
            expected: true,
            answer: Answer {
                verdict: Verdict::Unreached,
                certain: false,
                unlisted: false,
                accepted: None,
                refused: None,
            },
        };
        assert!(nothing.contradicted());
        assert_eq!(
            said(&nothing),
            "firewall:routes/a->b, which says that it is reached"
        );
        let assumed = Reach {
            claim: "firewall:closed/a->b".to_owned(),
            expected: false,
            answer: Answer {
                verdict: Verdict::Depends,
                certain: false,
                unlisted: true,
                accepted: Some(Way {
                    packet: "tcp from 10.0.0.1".to_owned(),
                    decided: Decision {
                        fate: "accepted",
                        by: By::Rule {
                            line: 9,
                            said: "`accept`".to_owned(),
                        },
                    },
                    assumed: vec![
                        "the set s, filled at run time, does not hold its ip saddr".to_owned(),
                    ],
                }),
                refused: None,
            },
        };
        assert!(assumed.contradicted());
        assert_eq!(
            said(&assumed),
            "firewall:closed/a->b, which says that nothing of it is reached: tcp from 10.0.0.1 \
             -- accepted at line 9 of the ruleset (`accept`), when the set s, filled at run \
             time, does not hold its ip saddr"
        );
    }

    /// Berlin's router at the end of the link `ber-ham`, which names its
    /// desks' network `lan-ber` and Hamburg's `lan-ham`, and not its
    /// administrators' `mgmt-ber` beside them.
    fn linked() -> Config {
        let project = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: \
                       exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: lan-ber\n    \
                       range: 192.168.10.0/24\n    vlan: 10\n  - name: mgmt-ber\n    range: \
                       192.168.11.0/28\n    vlan: 11\n  - name: lan-ham\n    range: \
                       192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    \
                       instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  - name: \
                       ber-ham\n    between: [gw-berlin, gw-hamburg]\n    networks: [lan-ber, \
                       lan-ham]\n";
        let files = [
            "networks:\n  - network: lan-ber\n    role: provider\n  - network: mgmt-ber\n    \
             role: provider\n  - network: uplink-ber\n    role: consumer\n    address: dhcp\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
            "networks:\n  - network: lan-ham\n    role: provider\n  - network: uplink-ham\n    \
             role: consumer\n    address: 198.51.100.20/24\n    gateway: 198.51.100.1\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        ];
        let mut berlin = atomos_config::recommended::every(project, &files)
            .expect("the configuration reads")
            .swap_remove(0);
        berlin.links[0].peer.key = Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned());
        berlin
    }

    /// Verifies: REQ-NET-852, REQ-FIREWALL-218. Technique: scenario, and
    /// mutation of the real ruleset: the administrators' network opened to
    /// the link, and the named network's rule out taken away. Oracle:
    /// specification (the ruling of 2026-12-30 on realuse-r12-1: a named
    /// network crosses, one not named crosses in neither direction) -- the
    /// claims naming the other site's network are asked across the link's
    /// tunnel and answered by the link's rules; each mutant is refused with
    /// the claim it contradicts.
    #[test]
    fn what_crosses_a_link_is_answered_by_its_rules_and_a_mutant_refused() {
        let config = linked();
        let (step, text) = written(&config);
        let reaches = answered(&config, &step, &text);
        // Across: accepted by the link's rule, unless what a threat feed
        // the machine fills holds is where it goes or whence; apart: never.
        for (id, expected) in [
            ("links:crosses/ber-ham/lan-ber/lan-ham", true),
            ("links:crosses/ber-ham/lan-ham/lan-ber", true),
            ("links:apart/ber-ham/lan-ham/mgmt-ber", false),
            ("links:apart/ber-ham/mgmt-ber/lan-ham", false),
        ] {
            let answered = reach(&reaches, id);
            assert_eq!(
                (
                    answered.expected,
                    answered.answer.verdict == Verdict::Unreached,
                    answered.contradicted()
                ),
                (expected, !expected, false),
                "{id}: {answered:#?}"
            );
        }
        let head = "type filter hook forward priority filter; policy drop;\n";
        let opened = text.replace(
            head,
            &format!("{head}\t\tiifname \"mgmt-ber\" oifname \"ber-ham\" accept\n"),
        );
        let said = refused(&config, &step, &opened);
        assert!(
            said.contains(
                "links:apart/ber-ham/mgmt-ber/lan-ham, which says that nothing of it is reached"
            ) && said.contains("(`iifname \"mgmt-ber\" oifname \"ber-ham\" accept`)"),
            "{said}"
        );
        let closed: String = text
            .lines()
            .filter(|line| !line.contains("iifname \"lan-ber\" oifname \"ber-ham\""))
            .flat_map(|line| [line, "\n"])
            .collect();
        let said = refused(&config, &step, &closed);
        assert!(
            said.contains("links:crosses/ber-ham/lan-ber/lan-ham, which says that it is reached"),
            "{said}"
        );
    }
}
