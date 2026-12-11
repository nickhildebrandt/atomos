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
fn reach(config: &Config) -> Factor {
    let Some(exposed) = config.exposed_network() else {
        return Factor {
            about: "reach",
            weight: 0,
            why: "no network the internet reaches into".to_owned(),
        };
    };
    let name = &exposed.name.value;
    let every = openings(config);
    let public: Vec<String> = every
        .iter()
        .filter(|opening| &opening.from == name)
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
    if !public.is_empty() {
        return Factor {
            about: "reach",
            weight: 2,
            why: format!("the internet reaches {}", public.join(", ")),
        };
    }
    let tunnelled = every.iter().any(|opening| &opening.from == name);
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
fn traffic(config: &Config) -> Factor {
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

/// Whether the machine keeps data: a database, or a pool -- what is lost
/// with it is not made again by building the image anew.
fn data(config: &Config) -> Factor {
    let mut kept = Vec::new();
    if let Some(postgres) = &config.postgres
        && !postgres.value.databases.is_empty()
    {
        let count = postgres.value.databases.len();
        kept.push(format!(
            "{count} database{}",
            if count == 1 { "" } else { "s" }
        ));
    }
    if let Some(storage) = &config.storage
        && !storage.pools.is_empty()
    {
        let names: Vec<&str> = storage
            .pools
            .iter()
            .map(|pool| pool.name.value.as_str())
            .collect();
        kept.push(format!(
            "the pool{} {}",
            if names.len() == 1 { "" } else { "s" },
            names.join(", ")
        ));
    }
    if kept.is_empty() {
        return Factor {
            about: "data",
            weight: 0,
            why: "it keeps no data an image does not make again".to_owned(),
        };
    }
    Factor {
        about: "data",
        weight: 1,
        why: format!("it keeps {}", kept.join(" and ")),
    }
}

/// What the analysis recommends: never required, and said with why.
fn recommendations(config: &Config) -> Vec<Recommendation> {
    let mut out = Vec::new();
    let keeps = data(config).weight > 0;
    if keeps && config.backup.is_none() {
        out.push(Recommendation {
            what: "backup",
            why: "it keeps data, and nothing backs it up: `backup` sends it elsewhere".to_owned(),
        });
    }
    for pool in config.storage.iter().flat_map(|storage| &storage.pools) {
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

#[cfg(test)]
mod tests {
    use super::{Level, assess};

    /// A machine on a network the internet reaches into, with `more`.
    fn machine(more: &str) -> crate::schema::Config {
        crate::read(
            "t.yaml",
            &format!(
                "name: gw\nnetworks:\n  - \
                 name: uplink\n    role: consumer\n    address: dhcp\n    internet: exposed\n{more}"
            ),
        )
        .unwrap_or_else(|error| panic!("{error}"))
    }

    #[test]
    fn a_machine_the_internet_reaches_nothing_of_is_low_and_says_why() {
        let assessment = assess(&machine(""));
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
        let alone = assess(&crate::read("t.yaml", "name: gw\n").expect("a machine"));
        assert_eq!(alone.level, Level::Low);
        assert_eq!(alone.factors[0].why, "no network the internet reaches into");
    }

    #[test]
    fn a_public_service_a_served_network_and_a_database_add_up() {
        let home = "  - name: home\n    role: provider\n    vlan: 10\n    address: \
                    192.168.1.1/24\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n";
        let public = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    ports: \
                      [tcp/443]\n    reachable_from: [uplink]\n";
        let database = "postgres:\n  databases:\n    - name: notes\n";

        let served = assess(&machine(home));
        assert_eq!(served.level, Level::Elevated);
        assert_eq!(
            served.said(),
            "this machine's risk is elevated: it serves home"
        );

        let tunnelled = assess(&machine(&format!(
            "{home}vault:\n  unlock: passphrase\nwireguard:\n  - network: home\n    peers:\n      - name: phone\n        \
             address: 192.168.1.30\n        key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        )));
        assert_eq!(tunnelled.level, Level::Elevated);
        assert_eq!(
            tunnelled.factors[0].why,
            "the internet reaches WireGuard alone"
        );

        let reached = assess(&machine(&format!("{home}{public}")));
        assert_eq!(reached.level, Level::High);
        let said = reached.said();
        assert!(
            said.contains("the internet reaches") && said.contains(" on tcp/443"),
            "{said}"
        );

        let all = assess(&machine(&format!("{home}{public}{database}")));
        assert_eq!(all.level, Level::Critical);
        assert!(all.said().contains("it keeps 1 database"));
        assert_eq!(all.recommendations.len(), 1, "{:?}", all.recommendations);
        assert_eq!(all.recommendations[0].what, "backup");
    }
}
