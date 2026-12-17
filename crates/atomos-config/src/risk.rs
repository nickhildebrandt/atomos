// SPDX-License-Identifier: Apache-2.0

//! What a machine risks (M5.16, Q-338): the analysis atomos makes of each
//! machine by itself, from how it is reached, what it carries for others and
//! the data it keeps -- an ordinal level rather than a number, because a
//! number would claim a precision nobody has, and every factor with the
//! reason it counts. It drives recommendations, never obligations (round
//! 16), and the tier of the warnings that depend on it (M3.30).

use crate::openings::{Of, openings};
use crate::schema::Config;
use crate::schema::networks::Role;

/// How much a machine risks, in four steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// Reached from inward networks alone, carrying nobody's traffic and
    /// keeping no data.
    Low,
    /// A service the internet reaches, or the traffic of others, or data --
    /// or two of the lesser ones.
    Elevated,
    /// A service the internet reaches and one thing more.
    High,
    /// Everything at once: the internet reaches a service of a machine that
    /// carries others' traffic and keeps data.
    Critical,
}

impl Level {
    /// The word a summary says it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Elevated => "elevated",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The level a sum of the factors' weights comes to.
    fn of(weight: u8) -> Self {
        match weight {
            0 => Self::Low,
            1 | 2 => Self::Elevated,
            3 => Self::High,
            _ => Self::Critical,
        }
    }
}

/// One thing the level is made of, and why it counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Factor {
    /// What it is about: `reach`, `traffic` or `data`.
    pub about: &'static str,
    /// How much it adds.
    pub weight: u8,
    /// Why, for this machine.
    pub why: String,
}

/// Something the analysis recommends, and never requires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    /// What: `backup`, `redundancy`.
    pub what: &'static str,
    /// Why, for this machine.
    pub why: String,
}

/// A machine's analysis: its level, what it is made of, what it recommends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// How much the machine risks.
    pub level: Level,
    /// Why: every factor, the ones that add nothing among them, so that a
    /// low level says why it is low.
    pub factors: Vec<Factor>,
    /// What it recommends.
    pub recommendations: Vec<Recommendation>,
}

impl Assessment {
    /// The level and the factors that raise it, in a few words: what a
    /// warning weighed by it says it is weighed by.
    #[must_use]
    pub fn said(&self) -> String {
        let raising: Vec<&str> = self
            .factors
            .iter()
            .filter(|factor| factor.weight > 0)
            .map(|factor| factor.why.as_str())
            .collect();
        if raising.is_empty() {
            format!("this machine's risk is {}", self.level.word())
        } else {
            format!(
                "this machine's risk is {}: {}",
                self.level.word(),
                raising.join("; ")
            )
        }
    }
}

/// The analysis of `config`.
#[must_use]
pub fn assess(config: &Config) -> Assessment {
    let factors = vec![reach(config), traffic(config), data(config)];
    let level = Level::of(factors.iter().map(|factor| factor.weight).sum());
    Assessment {
        level,
        factors,
        recommendations: recommendations(config),
    }
}

/// How the machine is reached: from the internet, a service the internet
/// reaches weighs most, `WireGuard` alone less -- an access is what a
/// machine on the internet is for, and it answers nobody without a key.
pub(crate) fn reach(config: &Config) -> Factor {
    if config.exposed_network().is_none() {
        return Factor {
            about: "reach",
            weight: 0,
            why: "no network the internet reaches into".to_owned(),
        };
    }
    let every = openings(config);
    let mut public: Vec<String> = every
        .iter()
        .filter(|opening| config.is_exposed(&opening.from))
        .filter(|opening| !matches!(opening.of, Of::WireGuard(_) | Of::Link(_)))
        .map(|opening| {
            format!(
                "{} on {}/{}",
                opening.because,
                opening.protocol.word(),
                opening.port
            )
        })
        .collect();
    // A service named for each of several ways out the internet reaches
    // into (Q-272) is one service: its openings are side by side.
    public.dedup();
    if !public.is_empty() {
        return Factor {
            about: "reach",
            weight: 2,
            why: format!("the internet reaches {}", public.join(", ")),
        };
    }
    let tunnelled = every.iter().any(|opening| config.is_exposed(&opening.from));
    Factor {
        about: "reach",
        weight: u8::from(tunnelled),
        why: if tunnelled {
            "the internet reaches WireGuard alone".to_owned()
        } else {
            "the internet reaches nothing".to_owned()
        },
    }
}

/// Whether the machine carries other machines' traffic: a network it serves,
/// or a route through it -- what fails or is taken over with it is theirs
/// too.
pub(crate) fn traffic(config: &Config) -> Factor {
    let served: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .map(|network| network.name.value.as_str())
        .collect();
    let routes = config.firewall.routes.len();
    // A route needs a network of this machine's own to route from (the
    // coherence check refuses one without), so a machine that serves none
    // carries nobody's traffic.
    if served.is_empty() {
        return Factor {
            about: "traffic",
            weight: 0,
            why: "it carries no other machine's traffic".to_owned(),
        };
    }
    let mut what = vec![format!("it serves {}", served.join(", "))];
    if routes > 0 {
        what.push(format!(
            "{routes} route{} through it",
            if routes == 1 { "" } else { "s" }
        ));
    }
    Factor {
        about: "traffic",
        weight: 1,
        why: what.join(", "),
    }
}

/// Whether the machine keeps data: a pool -- what is lost with it is not
/// made again by building the image anew.
pub(crate) fn data(config: &Config) -> Factor {
    if config.pools.is_empty() {
        return Factor {
            about: "data",
            weight: 0,
            why: "it keeps no data an image does not make again".to_owned(),
        };
    }
    let names: Vec<&str> = config
        .pools
        .iter()
        .map(|pool| pool.name.value.as_str())
        .collect();
    Factor {
        about: "data",
        weight: 1,
        why: format!(
            "it keeps the pool{} {}",
            if names.len() == 1 { "" } else { "s" },
            names.join(", ")
        ),
    }
}

/// Whether a hub pulls the machine's pools (Q-454).
fn sent(config: &Config) -> bool {
    config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.to.is_some())
}

/// What the analysis recommends: never required, and said with why.
fn recommendations(config: &Config) -> Vec<Recommendation> {
    let mut out = Vec::new();
    let keeps = data(config).weight > 0;
    let holds = config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.holding.is_some());
    if holds {
        out.push(Recommendation {
            what: "backup",
            why: "it holds its site's backups, whose one copy is here: a second, at another \
                  site, keeps them through the loss of this one (3-2-1), which atomos does not \
                  build yet"
                .to_owned(),
        });
    } else if keeps && !sent(config) {
        out.push(Recommendation {
            what: "backup",
            why: "it keeps data, and nothing backs it up: a pool of another machine of its \
                  site that `holds: backups` pulls it"
                .to_owned(),
        });
    }
    for pool in &config.pools {
        if pool.disks.value == 1 {
            out.push(Recommendation {
                what: "redundancy",
                why: format!(
                    "the pool {} is on one disk: a disk that fails takes it, and a second one \
                     mirrors it",
                    pool.name.value
                ),
            });
        }
    }
    out
}

/// The weight on a warning's own path from which it is required: a build
/// error until acknowledged (M3.30, rule 3.1).
pub const REQUIRED: u8 = 2;

/// One warning, weighed by the factors on its own path -- never by the
/// machine's level, which mixes what has nothing to do with it (Q-338).
/// Carried in a build's record for the warnings a machine's hardware raises
/// after the build (decision 0099), which `atomos doctor` tiers by it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Weighed {
    /// What its factors add up to.
    pub weight: u8,
    /// Each factor, as it holds here.
    pub reasons: Vec<String>,
}

impl Weighed {
    /// Factors and their weights, added up.
    fn of(parts: Vec<(u8, String)>) -> Self {
        Self {
            weight: parts.iter().map(|(weight, _)| weight).sum(),
            reasons: parts.into_iter().map(|(_, why)| why).collect(),
        }
    }

    /// Whether it is required here.
    #[must_use]
    pub fn required(&self) -> bool {
        self.weight >= REQUIRED
    }

    /// Which, and by which factors.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "{} here: {}",
            if self.required() {
                "required"
            } else {
                "a warning, not required,"
            },
            self.reasons.join("; ")
        )
    }
}

/// The weights of the factors, apart from where they are read: what the
/// monotonicity test holds every warning's weighing to.
pub mod weights {
    /// Root over SSH: how SSH is reached, and the data root holds with it.
    #[must_use]
    pub fn root_over_ssh(ssh_reach: u8, data: u8) -> u8 {
        ssh_reach + data
    }

    /// Names passed on unchecked: to how many others, and how the machine
    /// is reached.
    #[must_use]
    pub fn without_dnssec(traffic: u8, reach: u8) -> u8 {
        traffic + reach
    }

    /// Errors found and not repaired: the data, and less where a backup
    /// keeps another copy.
    #[must_use]
    pub fn without_integrity(data: u8, backed_up: bool) -> u8 {
        data.saturating_sub(u8::from(backed_up))
    }

    /// Members on disks anybody can take out: the data, and less where the
    /// pool is encrypted -- a disk carried away, or a copy put in its place,
    /// holds nothing the vault's key does not open.
    #[must_use]
    pub fn on_external_disks(data: u8, encrypted: bool) -> u8 {
        data.saturating_sub(u8::from(encrypted))
    }

    /// What has no business on the internet, reached from it: the reach
    /// itself, and the data behind it.
    #[must_use]
    pub fn reached_from_the_internet(data: u8) -> u8 {
        1 + data
    }

    /// What the services keep, in memory: two for each place lost at every
    /// start, as each is one whose loss leaves somebody unprotected.
    #[must_use]
    pub fn state_in_memory(places: u8) -> u8 {
        places.saturating_mul(2)
    }

    /// A machine below what its image recommends: what runs short with it
    /// -- the traffic it carries for others, and the data it keeps.
    #[must_use]
    pub fn below_recommended(traffic: u8, data: u8) -> u8 {
        traffic + data
    }
}

/// How SSH is reached: from the internet two, from a `WireGuard` network
/// one, from networks of one's own none.
fn ssh_reach(config: &Config, ssh: &crate::schema::Ssh) -> (u8, String) {
    let named = |name: &str| {
        config
            .networks
            .iter()
            .find(|network| network.name.value == name)
    };
    let reach = ssh
        .reachable_from
        .value
        .iter()
        .filter_map(|name| named(&name.value))
        .map(|network| {
            if network.marked_exposed().is_some() {
                2
            } else {
                u8::from(config.is_tunnel(network))
            }
        })
        .max()
        .unwrap_or(0);
    let why = match reach {
        2 => "SSH is reached from the internet",
        1 => "SSH is reached through WireGuard",
        _ => "SSH is reached from networks of the machine's own alone",
    };
    (reach, why.to_owned())
}

/// Root over SSH (`root-over-ssh`) on `ssh`, weighed.
#[must_use]
pub fn root_over_ssh(config: &Config, ssh: &crate::schema::Ssh) -> Weighed {
    let (reach, by) = ssh_reach(config, ssh);
    let data = data(config);
    Weighed {
        weight: weights::root_over_ssh(reach, data.weight),
        ..Weighed::of(vec![(reach, by), (data.weight, data.why)])
    }
}

/// Names passed on unchecked (`dns-without-dnssec`), weighed.
#[must_use]
pub fn without_dnssec(config: &Config) -> Weighed {
    let traffic = traffic(config);
    let reach = reach(config);
    Weighed {
        weight: weights::without_dnssec(traffic.weight, reach.weight),
        ..Weighed::of(vec![
            (traffic.weight, traffic.why),
            (reach.weight, reach.why),
        ])
    }
}

/// The resolvers upstream asked in the clear (`dns-in-the-clear`), weighed
/// as names passed on unchecked are: what is read and changed on the way
/// reaches every client the machine serves.
#[must_use]
pub fn in_the_clear(config: &Config) -> Weighed {
    without_dnssec(config)
}

/// A pool that finds its errors and does not repair them
/// (`pool-without-integrity`), weighed: a pool is data, two, and a backup
/// keeps another copy of it.
#[must_use]
pub fn without_integrity(config: &Config) -> Weighed {
    let backed_up = sent(config);
    Weighed {
        weight: weights::without_integrity(2, backed_up),
        ..Weighed::of(vec![
            (2, "the pool holds the machine's data".to_owned()),
            (
                0,
                if backed_up {
                    "a backup keeps another copy, which counts one less".to_owned()
                } else {
                    "nothing backs it up".to_owned()
                },
            ),
        ])
    }
}

/// A pool whose members may be on disks anybody can take out
/// (`pool-on-external-disks`), weighed: a pool is data, two, and one less
/// where it is encrypted.
#[must_use]
pub fn on_external_disks(pool: &crate::schema::storage::Pool) -> Weighed {
    let encrypted = pool.is_encrypted();
    Weighed {
        weight: weights::on_external_disks(2, encrypted),
        ..Weighed::of(vec![
            (2, "the pool holds the machine's data".to_owned()),
            (
                0,
                if encrypted {
                    "it is encrypted, which counts one less".to_owned()
                } else {
                    "it is not encrypted".to_owned()
                },
            ),
        ])
    }
}

/// What the services keep, in memory on a machine with no pool
/// (`state-in-memory`, decision 0094), weighed: each place lost at every
/// start leaves somebody unprotected -- a lease another client is handed, a
/// listed domain answered -- and weighs two on its own, so the warning is
/// required wherever it is raised (the owner's rule of 2026-12-16: what is
/// security-related stops the build until it is fixed or acknowledged).
#[must_use]
pub fn state_in_memory(config: &Config) -> Weighed {
    let lost = config.state_places();
    Weighed {
        weight: weights::state_in_memory(u8::try_from(lost.len()).unwrap_or(u8::MAX)),
        ..Weighed::of(
            lost.into_iter()
                .map(|place| (2, format!("{} are lost at every start", place.holds)))
                .collect(),
        )
    }
}

/// What has no business on the internet, reached from it
/// (`reached-from-the-internet`), weighed: `behind` is whether data lies
/// behind it -- a database always, SSH and a service where the machine
/// keeps any.
#[must_use]
pub fn reached_from_the_internet(config: &Config, database: bool) -> Weighed {
    let data = data(config);
    let behind = u8::from(database || data.weight > 0);
    Weighed {
        weight: weights::reached_from_the_internet(behind),
        ..Weighed::of(vec![
            (1, "the internet reaches it".to_owned()),
            (
                behind,
                if database {
                    "a database is behind it".to_owned()
                } else {
                    data.why
                },
            ),
        ])
    }
}

/// A machine below what its image recommends in a dimension of its
/// hardware (`below-recommended-*`, decision 0099), weighed: a machine short
/// of memory, processors or ports runs short under load, and what runs
/// short with it is the traffic it carries for others and the data it
/// keeps -- so a router that keeps a pool is required to acknowledge it,
/// and a machine that does neither is warned.
#[must_use]
pub fn below_recommended(config: &Config) -> Weighed {
    let traffic = traffic(config);
    let data = data(config);
    Weighed {
        weight: weights::below_recommended(traffic.weight, data.weight),
        ..Weighed::of(vec![(traffic.weight, traffic.why), (data.weight, data.why)])
    }
}

#[cfg(test)]
mod tests {
    use super::{Level, assess};

    /// A machine on a network the internet reaches into, `uplink`, with
    /// `more` after its attachment to it, in a project whose blocks have
    /// `project` after that network.
    fn machine(project: &str, more: &str) -> crate::schema::Config {
        crate::recommended::on(
            &format!("networks:\n  - name: uplink\n    internet: exposed\n{project}"),
            &format!("networks:\n  - network: uplink\n{more}"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
    }

    #[test]
    fn a_machine_the_internet_reaches_nothing_of_is_low_and_says_why() {
        let assessment = assess(&machine("", ""));
        assert_eq!(assessment.level, Level::Low);
        assert_eq!(assessment.said(), "this machine's risk is low");
        assert!(
            assessment
                .factors
                .iter()
                .any(|factor| factor.why == "the internet reaches nothing")
        );
        assert_eq!(assessment.recommendations, Vec::new());
        // Nor on a machine with no internet at all.
        let alone =
            assess(&crate::recommended::alone("gw.atomos.yaml", "gw", "").expect("a machine"));
        assert_eq!(alone.level, Level::Low);
        assert_eq!(alone.factors[0].why, "no network the internet reaches into");
    }

    #[test]
    fn a_public_service_a_served_network_and_a_pool_add_up() {
        let network = "  - name: home\n    range: 192.168.1.0/24\n    vlan: 10\n";
        let project = format!("{network}domain: home.arpa\n");
        let home = "  - network: home\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                    149.112.112.112]\nvault:\n  unlock: passphrase\n";
        let public = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                      [tcp/443]\n    reachable_from: [uplink]\n";
        let pool = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
                    path: /srv\n";

        let served = assess(&machine(&project, home));
        assert_eq!(served.level, Level::Elevated);
        assert_eq!(
            served.said(),
            "this machine's risk is elevated: it serves home"
        );

        let tunnelled = assess(&machine(
            &format!(
                "{network}    wireguard:\n      peers:\n        - name: phone\n          \
                 address: 192.168.1.30\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\ndomain: home.arpa\n"
            ),
            home,
        ));
        assert_eq!(tunnelled.level, Level::Elevated);
        assert_eq!(
            tunnelled.factors[0].why,
            "the internet reaches WireGuard alone"
        );

        let reached = assess(&machine(&project, &format!("{home}{public}")));
        assert_eq!(reached.level, Level::High);
        let said = reached.said();
        assert!(
            said.contains("the internet reaches") && said.contains(" on tcp/443"),
            "{said}"
        );

        let all = assess(&machine(&project, &format!("{home}{public}{pool}")));
        assert_eq!(all.level, Level::Critical);
        assert!(all.said().contains("it keeps the pool data"));
        assert_eq!(all.recommendations.len(), 1, "{:?}", all.recommendations);
        assert_eq!(all.recommendations[0].what, "backup");
    }

    #[test]
    fn a_service_the_internet_reaches_by_the_next_way_out_is_reached_and_said_once() {
        // Two ways out the internet reaches into (Q-272): a service named
        // for the second is reached as one named for the first, and a
        // service named for both is one service.
        let ordered = |more: &str| {
            machine(
                "  - name: dsl\n    internet: exposed\n",
                &format!("    priority: 1\n  - network: dsl\n    priority: 2\n{more}"),
            )
        };
        let web = |from: &str| {
            format!(
                "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                 [tcp/443]\n    reachable_from: [{from}]\n"
            )
        };
        assert_eq!(
            assess(&ordered(&web("dsl"))).factors[0].why,
            "the internet reaches service web, which this file asked for on tcp/443"
        );
        assert_eq!(
            assess(&ordered(&web("uplink, dsl"))).factors[0].why,
            "the internet reaches service web, which this file asked for on tcp/443"
        );
    }

    proptest::proptest! {
        /// Raising any factor never lowers a warning's weight, and so never
        /// its tier; a backup never raises it (M3.30).
        #[test]
        fn a_heavier_factor_never_makes_a_warning_lighter(
            reach in 0u8..3, data in 0u8..3, traffic in 0u8..3, more in 0u8..3, backed_up: bool,
            encrypted: bool,
        ) {
            use super::weights::{
                below_recommended, on_external_disks, reached_from_the_internet, root_over_ssh,
                state_in_memory, without_dnssec, without_integrity,
            };
            proptest::prop_assert!(
                below_recommended(traffic + more, data) >= below_recommended(traffic, data)
            );
            proptest::prop_assert!(
                below_recommended(traffic, data + more) >= below_recommended(traffic, data)
            );
            proptest::prop_assert!(root_over_ssh(reach + more, data) >= root_over_ssh(reach, data));
            proptest::prop_assert!(root_over_ssh(reach, data + more) >= root_over_ssh(reach, data));
            proptest::prop_assert!(
                without_dnssec(traffic + more, reach) >= without_dnssec(traffic, reach)
            );
            proptest::prop_assert!(
                without_dnssec(traffic, reach + more) >= without_dnssec(traffic, reach)
            );
            proptest::prop_assert!(
                without_integrity(data + more, backed_up) >= without_integrity(data, backed_up)
            );
            proptest::prop_assert!(without_integrity(data, true) <= without_integrity(data, false));
            proptest::prop_assert!(
                on_external_disks(data + more, encrypted) >= on_external_disks(data, encrypted)
            );
            proptest::prop_assert!(on_external_disks(data, true) <= on_external_disks(data, false));
            proptest::prop_assert!(
                reached_from_the_internet(data + more) >= reached_from_the_internet(data)
            );
            proptest::prop_assert!(state_in_memory(data + more) >= state_in_memory(data));
        }
    }

    #[test]
    fn each_warning_is_required_where_its_own_factors_weigh_two() {
        use super::REQUIRED;
        use super::weights::{
            below_recommended, on_external_disks, reached_from_the_internet, root_over_ssh,
            state_in_memory, without_dnssec, without_integrity,
        };
        // Below the recommended hardware: a warning where the machine
        // carries others' traffic or keeps data, required where it does
        // both.
        assert!(below_recommended(0, 0) < REQUIRED);
        assert!(below_recommended(1, 0) < REQUIRED);
        assert!(below_recommended(0, 1) < REQUIRED);
        assert!(below_recommended(1, 1) >= REQUIRED);
        // Root over SSH: from the LAN, or through WireGuard with no data, a
        // warning; from the internet, or through WireGuard to data, required.
        assert!(root_over_ssh(0, 1) < REQUIRED);
        assert!(root_over_ssh(1, 0) < REQUIRED);
        assert!(root_over_ssh(1, 1) >= REQUIRED);
        assert!(root_over_ssh(2, 0) >= REQUIRED);
        // Names unchecked: for others on a machine reached by nothing, a
        // warning; for others where the internet reaches it, required.
        assert!(without_dnssec(1, 0) < REQUIRED);
        assert!(without_dnssec(0, 1) < REQUIRED);
        assert!(without_dnssec(1, 1) >= REQUIRED);
        // A pool unrepaired: required, unless a backup keeps another copy.
        assert!(without_integrity(2, false) >= REQUIRED);
        assert!(without_integrity(2, true) < REQUIRED);
        // A pool on disks anybody can take out: required, unless encrypted.
        assert!(on_external_disks(2, false) >= REQUIRED);
        assert!(on_external_disks(2, true) < REQUIRED);
        // Reached from the internet: a warning, required with data behind.
        assert!(reached_from_the_internet(0) < REQUIRED);
        assert!(reached_from_the_internet(1) >= REQUIRED);
        // What the services keep in memory: required for one place lost.
        assert!(state_in_memory(1) >= REQUIRED);
        assert_eq!(state_in_memory(200), u8::MAX);
    }

    #[test]
    fn root_over_ssh_through_wireguard_with_no_data_weighs_one() {
        let blocks = "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n  \
                      - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
                      - name: phone\n          address: 10.99.0.2\n          key: \
                      AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
        let source = "networks:\n  - network: wan\n  - network: vpn\n    role: provider\ndns:\n  \
                      upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nssh:\n  \
                      reachable_from: [vpn]\n  users:\n    - user: root\n      keys: [generate]\n";
        let config = crate::recommended::on(blocks, source)
            .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
        let ssh = config.ssh.as_ref().expect("ssh");
        let weighed = super::root_over_ssh(&config, ssh);
        assert_eq!(weighed.weight, 1);
        assert_eq!(weighed.reasons[0], "SSH is reached through WireGuard");
    }
}
