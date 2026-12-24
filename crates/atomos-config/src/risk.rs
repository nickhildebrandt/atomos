// SPDX-License-Identifier: Apache-2.0

//! What a machine risks (M5.16, Q-338): the analysis atomos makes of each
//! machine by itself, from how it is reached, what it carries for others and
//! the data it keeps -- an ordinal level rather than a number, because a
//! number would claim a precision nobody has, and every factor with the
//! reason it counts. It decides whether a finding about a circumstance
//! exists for a machine and says why -- redundancy, a backup, one
//! administrator -- and never that an existing finding stops holding the
//! build (decision 0154).

use crate::openings::{Of, openings};
use crate::schema::Config;
use crate::schema::networks::Role;
use crate::schema::storage::{Pool, Workload};
use crate::warnings::Warning;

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

/// A machine's analysis: its level, and what it is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// How much the machine risks.
    pub level: Level,
    /// Why: every factor, the ones that add nothing among them, so that a
    /// low level says why it is low.
    pub factors: Vec<Factor>,
}

impl Assessment {
    /// The level and the factors that raise it, in a few words.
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
    Assessment { level, factors }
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

/// Whether a pool of the machine holds its site's backups (Q-454).
pub(crate) fn holds_backups(config: &Config) -> bool {
    config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.holding.is_some())
}

/// Why other machines, or people beyond the machine's own, depend on it:
/// the internet reaching a service of it (`WireGuard` alone answers nobody
/// without a key, and weighs nothing here), the traffic it carries for
/// others, the services it hosts. Empty where nobody does -- a single
/// office machine.
pub(crate) fn depended_on(config: &Config) -> Vec<String> {
    let mut why = Vec::new();
    let reach = reach(config);
    if reach.weight > 1 {
        why.push(reach.why);
    }
    let traffic = traffic(config);
    if traffic.weight > 0 {
        why.push(traffic.why);
    }
    if !config.services.is_empty() {
        why.push("it hosts services".to_owned());
    }
    why
}

/// Why the machine's pools are to be redundant -- two copies of every
/// block, so that a checksum error is repaired and a failed disk takes
/// nothing down -- where the analysis requires it: a machine others depend
/// on, or one that holds its site's backups (Q-337: a single office machine
/// needs no mirror, a server providing services does; the owner's rule of
/// 2026-12-20). Empty where it is not required.
#[must_use]
pub fn redundancy(config: &Config) -> Vec<String> {
    let mut why = depended_on(config);
    if holds_backups(config) {
        why.push("it holds its site's backups".to_owned());
    }
    why
}

/// Why the pool `pool` is to be redundant: why its machine's pools are
/// ([`redundancy`]), and each dataset of it that holds a database
/// (zfs-tuning §10.4), whose pages a lost disk takes with every write since
/// its last backup. Empty where it is not required.
#[must_use]
pub fn pool_redundancy(config: &Config, pool: &Pool) -> Vec<String> {
    let mut why = redundancy(config);
    why.extend(
        pool.datasets
            .iter()
            .filter(|dataset| {
                dataset
                    .holds
                    .as_ref()
                    .is_some_and(|holds| holds.value == Workload::Database)
            })
            .map(|dataset| format!("its dataset {} holds a database", dataset.name.value)),
    );
    why
}

/// Why the machine is to be backed up, where the analysis requires it: it
/// keeps data on a pool -- what is lost with it is not made again by
/// building the image anew -- and is not its site's hub, whose own copy is
/// [`crate::warnings::BACKUPS_HELD_ONCE`]'s. None where it keeps none, or a
/// hub pulls it already -- never a class's devices, which have no fixed
/// address a hub reaches them at (Q-454): a class with a pool is required
/// a backup it cannot be given, and its finding says where its data goes
/// instead.
#[must_use]
pub fn backup(config: &Config) -> Option<String> {
    let data = data(config);
    (data.weight > 0 && !sent(config) && !holds_backups(config)).then_some(data.why)
}

/// The machines of the project whose SSH host certificates lag (Q-485:
/// "the risk analysis when devices lag"; decision 0268): of `certificates`
/// -- each machine with the moment its certificate ends, in seconds since
/// 1970 -- every one that ends within
/// [`atomos_vault::ssh::RENEWED_DAYS`] of `now`, or ended, a finding each,
/// saying the day and how long it holds. A build an owner's key opens the
/// vault for issues it again; until one does, the day it ends every client
/// that trusts the project's authority refuses the machine.
#[must_use]
pub fn lagging_host_certificates(certificates: &[(String, u64)], now: u64) -> Vec<Warning> {
    const DAY: u64 = 24 * 60 * 60;
    certificates
        .iter()
        .filter(|(_, ends)| ends.saturating_sub(now) <= atomos_vault::ssh::RENEWED_DAYS * DAY)
        .map(|(machine, ends)| {
            let day = atomos_vault::administrator::Day::of(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(*ends),
            );
            let said = if *ends <= now {
                format!(
                    "{machine}'s SSH host certificate ended on {day}: every client that trusts \
                     the project's SSH host authority refuses it -- an owner builds it, whose \
                     key opens the vault and issues the certificate again"
                )
            } else {
                let when = match (ends - now) / DAY {
                    0 => "within a day".to_owned(),
                    1 => "in a day".to_owned(),
                    days => format!("in {days} days"),
                };
                format!(
                    "{machine}'s SSH host certificate ends on {day} -- {when}: an owner builds \
                     it, whose key opens the vault and issues it again; an update built without \
                     the vault ships the certificate it has, and on that day every client that \
                     trusts the project's SSH host authority refuses the machine"
                )
            };
            Warning::new(&crate::warnings::SSH_HOST_CERTIFICATE_ENDING, said)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{Level, assess, lagging_host_certificates};

    #[test]
    fn a_certificate_within_two_months_of_its_end_lags_and_one_further_off_does_not() {
        const DAY: u64 = 86_400;
        // 2026-12-22, noon.
        let now = 1_797_940_800;
        let lagging = lagging_host_certificates(
            &[
                ("gw".to_owned(), now + 61 * DAY),
                ("files".to_owned(), now + 60 * DAY),
                ("edge-a".to_owned(), now + DAY + 1),
                ("edge-b".to_owned(), now + 1),
                ("desk".to_owned(), now),
            ],
            now,
        );
        let said: Vec<String> = lagging
            .iter()
            .map(|warning| format!("{}: {}", warning.id(), warning.text))
            .collect();
        assert_eq!(
            said,
            [
                "ssh-host-certificate-ending: files's SSH host certificate ends on 2027-02-20 -- \
                 in 60 days: an owner builds it, whose key opens the vault and issues it again; \
                 an update built without the vault ships the certificate it has, and on that day \
                 every client that trusts the project's SSH host authority refuses the machine",
                "ssh-host-certificate-ending: edge-a's SSH host certificate ends on 2026-12-23 \
                 -- in a day: an owner builds it, whose key opens the vault and issues it again; \
                 an update built without the vault ships the certificate it has, and on that day \
                 every client that trusts the project's SSH host authority refuses the machine",
                "ssh-host-certificate-ending: edge-b's SSH host certificate ends on 2026-12-22 \
                 -- within a day: an owner builds it, whose key opens the vault and issues it \
                 again; an update built without the vault ships the certificate it has, and on \
                 that day every client that trusts the project's SSH host authority refuses the \
                 machine",
                "ssh-host-certificate-ending: desk's SSH host certificate ended on 2026-12-22: \
                 every client that trusts the project's SSH host authority refuses it -- an \
                 owner builds it, whose key opens the vault and issues the certificate again",
            ],
            "one finding for each machine that lags, by its day; none two months off"
        );
    }

    /// A machine on a network the internet reaches into, `uplink`, with
    /// `more` after its attachment to it, in a project whose blocks have
    /// `project` after that network.
    fn machine(project: &str, more: &str) -> crate::schema::Config {
        crate::recommended::on(
            &format!("networks:\n  - name: uplink\n    internet: exposed\n{project}"),
            &format!("networks:\n  - network: uplink\n{more}"),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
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
        assert_eq!(super::redundancy(&machine("", "")), Vec::<String>::new());
        assert_eq!(super::backup(&machine("", "")), None);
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
        // It keeps data nothing backs up, and others depend on it: both
        // required, each said with why.
        assert_eq!(
            super::backup(&machine(&project, &format!("{home}{public}{pool}"))).as_deref(),
            Some("it keeps the pool data")
        );
        let redundant = super::redundancy(&machine(&project, &format!("{home}{public}{pool}")));
        assert_eq!(redundant.len(), 3, "{redundant:?}");
        assert_eq!(redundant[1], "it serves home");
        assert_eq!(redundant[2], "it hosts services");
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

    /// The project's blocks and a machine's own lines, with each of the
    /// circumstances the analysis weighs on or off: a network it serves, a
    /// service, the service reached from the internet, a pool, its site's
    /// backups held on that pool.
    fn circumstanced(
        (serves, hosts, exposed): (bool, bool, bool),
        (pooled, holding): (bool, bool),
    ) -> crate::schema::Config {
        let project = format!(
            "  - name: home\n    range: 192.168.1.0/24\n    vlan: 10\n{}domain: home.arpa\n",
            if serves { "" } else { "    internet: none\n" }
        );
        let mut own = String::from("  - network: home\n");
        if serves {
            own.push_str("    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n");
        }
        if serves || holding {
            own.push_str("vault:\n  unlock: passphrase\n");
        }
        if hosts {
            own.push_str(
                "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                 [tcp/443]\n    reachable_from: [",
            );
            own.push_str(if exposed { "uplink" } else { "home" });
            own.push_str("]\n");
        }
        if pooled {
            own.push_str("pools:\n  - name: data\n    disks: 2\n");
            if holding {
                own.push_str("    holds: backups\n");
            }
            own.push_str("    datasets:\n      - name: srv\n        path: /srv\n");
        }
        machine(&project, &own)
    }

    proptest::proptest! {
        /// Redundancy is required exactly where others depend on the
        /// machine or it holds its site's backups, and a backup exactly
        /// where it keeps data no hub pulls and holds no backups itself --
        /// a hub is its own site's copy (decision 0154, Q-337).
        #[test]
        fn a_requirement_follows_its_circumstances_and_only_them(
            serves: bool, hosts: bool, exposed: bool, pooled: bool, holding: bool,
        ) {
            let holding = pooled && holding;
            let config = circumstanced((serves, hosts, exposed && hosts), (pooled, holding));
            proptest::prop_assert_eq!(
                !super::redundancy(&config).is_empty(),
                serves || hosts || holding
            );
            proptest::prop_assert_eq!(super::backup(&config).is_some(), pooled && !holding);
        }
    }

    #[test]
    fn a_machine_reached_through_wireguard_alone_is_depended_on_by_nobody() {
        let blocks = "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n  \
                      - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        \
                      - name: phone\n          address: 10.99.0.2\n          key: \
                      AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";
        let source = "networks:\n  - network: wan\n  - network: vpn\n    role: provider\ndns:\n  \
                      upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
        let config = crate::recommended::on(blocks, source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(super::reach(&config).weight, 1);
        // The tunnel it serves is traffic of others', and the reach of
        // WireGuard alone adds nothing.
        assert_eq!(
            super::depended_on(&config),
            vec!["it serves vpn".to_owned()]
        );
    }
}
