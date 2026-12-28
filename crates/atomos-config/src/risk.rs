// SPDX-License-Identifier: Apache-2.0

//! What a machine risks (M5.16, Q-338): the analysis atomos makes of each
//! machine by itself, from how it is reached, what it carries for others and
//! the data it keeps -- an ordinal level rather than a number, because a
//! number would claim a precision nobody has, and every factor with the
//! reason it counts. It decides whether a finding about a circumstance
//! exists for a machine and says why -- redundancy, a backup, one
//! administrator -- and never that an existing finding stops holding the
//! build (decision 0154).

use atomos_catalogue::Severity;

use crate::openings::{Of, internet_reachable};
use crate::schema::Config;
use crate::schema::networks::Role;
use crate::schema::storage::{Pool, Workload};
use crate::warnings::Warning;

/// The impact a sum of the factors' weights comes to: what is at stake on
/// the machine, before the scale of what depends on it ([`severity`]).
fn impact(weight: u8) -> Severity {
    match weight {
        0 => Severity::Low,
        1 | 2 => Severity::Medium,
        3 => Severity::High,
        _ => Severity::Critical,
    }
}

/// How many depend on a project, in the steps of the European Commission's
/// Recommendation 2003/361/EC on the definition of micro, small and
/// medium-sized enterprises (Annex, Article 2): fewer than 10 persons, fewer
/// than 50, fewer than 250, and more -- the one widely adopted line between
/// a handful and an organisation, so that no threshold here is atomos's own
/// guess (Q-443). Ordered: a larger tier is greater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Fewer than 10: a household, a handful of people or machines.
    Micro,
    /// Fewer than 50.
    Small,
    /// Fewer than 250.
    Medium,
    /// 250 or more.
    Large,
}

impl Tier {
    /// Every tier, the smallest first.
    pub const ALL: [Self; 4] = [Self::Micro, Self::Small, Self::Medium, Self::Large];

    /// The tier of `count` people or machines.
    #[must_use]
    pub fn of(count: u64) -> Self {
        match count {
            0..10 => Self::Micro,
            10..50 => Self::Small,
            50..250 => Self::Medium,
            _ => Self::Large,
        }
    }

    /// The word a summary says it with: the Recommendation's.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Micro => "micro",
            Self::Small => "small",
            Self::Medium => "medium-sized",
            Self::Large => "large",
        }
    }
}

/// The scale of a machine's project (Q-617): how many people work from its
/// sites -- each site's required headcount (decision 0154) -- and how many
/// machines it has. Never in a file, taken from the project as each machine
/// is assembled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Scale {
    /// The people of every site of the project, together.
    pub people: u64,
    /// Its machines, each one -- a pair's two members two -- and a class's
    /// machines none of their own: they are its people's, counted as people.
    pub machines: u64,
}

impl Scale {
    /// Its tier: the greater of its people's and its machines'.
    #[must_use]
    pub fn tier(self) -> Tier {
        Tier::of(self.people).max(Tier::of(self.machines))
    }

    /// In a few words, as a finding says it.
    #[must_use]
    pub fn said(self) -> String {
        format!(
            "{} {} at its sites and {} machine{}",
            self.people,
            if self.people == 1 { "person" } else { "people" },
            self.machines,
            if self.machines == 1 { "" } else { "s" }
        )
    }
}

/// A finding's severity (Q-617, roadmap M4.83): its `impact` -- what is at
/// stake where it is raised -- against the `tier` of what depends on it, in
/// one risk matrix after NIST SP 800-30 Rev. 1 (Appendix I, Table I-2), whose
/// likelihood axis is the scale here. Monotone in both: a greater impact or a
/// larger scale never lowers it, and a household's finding of the greatest
/// impact is no more than high.
#[must_use]
pub fn severity(impact: Severity, tier: Tier) -> Severity {
    use Severity::{Critical, High, Low, Medium};
    const MATRIX: [[Severity; 4]; 4] = [
        // Micro, Small, Medium, Large.
        [Low, Low, Medium, Medium],
        [Low, Medium, Medium, High],
        [Medium, Medium, High, Critical],
        [High, High, Critical, Critical],
    ];
    let row = match impact {
        Low => 0,
        Medium => 1,
        High => 2,
        Critical => 3,
    };
    let column = match tier {
        Tier::Micro => 0,
        Tier::Small => 1,
        Tier::Medium => 2,
        Tier::Large => 3,
    };
    MATRIX[row][column]
}

/// `impact`, a finding's own, raised by the `exposure` of the machine it is
/// raised on ([`assess`]: how the internet reaches it, what it carries for
/// others, what it keeps -- known facts, never a role): one step where that
/// comes to high or more, as a weakness of a machine the internet reaches
/// and others depend on is more likely used against it (NIST SP 800-30
/// Rev. 1, Appendix G, the exposure of the system); none below. Monotone in
/// both, and it keeps the order of a machine's findings: every finding of
/// one machine is raised alike, so that the one to mend first stays first.
#[must_use]
pub fn exposed(impact: Severity, exposure: Severity) -> Severity {
    if exposure < Severity::High {
        return impact;
    }
    match impact {
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::Critical,
    }
}

/// Each of `raised`, the findings of `config`, with its severity: the one
/// place a finding about a configuration is judged (Q-617). A held finding's
/// own impact -- its entry's ([`atomos_catalogue::Entry::impact`]) -- raised by
/// the machine's exposure ([`exposed`]), against its project's scale
/// ([`severity`]); a finding its producer weighed already keeps its weight,
/// and one not held -- what an operation met, information, a refusal -- has
/// none.
#[must_use]
pub fn judged(config: &Config, raised: Vec<Warning>) -> Vec<Warning> {
    let exposure = assess(config).level;
    let tier = config.scale.tier();
    raised
        .into_iter()
        .map(|warning| match (warning.severity, warning.entry.impact) {
            (None, Some(impact)) => warning.weighed(severity(exposed(impact, exposure), tier)),
            _ => warning,
        })
        .collect()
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

/// A machine's analysis: its impact, and what it is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assessment {
    /// What is at stake on the machine, before its project's scale.
    pub level: Severity,
    /// Why: every factor, the ones that add nothing among them, so that a
    /// low level says why it is low.
    pub factors: Vec<Factor>,
}

impl Assessment {
    /// Whether the machine's risk is elevated or above -- medium, high or
    /// critical, any factor raising it: the internet reaching it, other
    /// machines' traffic carried, data kept. Where a finding of a
    /// circumstance exists only on such a machine -- an application of the
    /// project's own with no test of its behaviour (decision 0277 §9, the
    /// owner's F5 (a)) -- a machine of low risk raises nothing, not even a
    /// note.
    #[must_use]
    pub fn elevated(&self) -> bool {
        self.level > Severity::Low
    }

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
    let level = impact(factors.iter().map(|factor| factor.weight).sum());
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
    let reachable = internet_reachable(config);
    let mut public: Vec<String> = reachable
        .iter()
        .filter(|opening| !matches!(opening.of(), Of::WireGuard(_) | Of::Link(_)))
        .map(|opening| {
            format!(
                "{} on {}/{}",
                opening.because(),
                opening.protocol().word(),
                opening.port()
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
    let tunnelled = !reachable.is_empty();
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
/// made again by building the image anew. Without one, its people's homes
/// ([`Config::homes`]) are named where it has any: what they save lies in
/// memory and is gone at every start, so the homes are nothing a backup
/// could hold -- they weigh nothing here, and `state-in-memory` holds the
/// build for them.
pub(crate) fn data(config: &Config) -> Factor {
    if config.pools.is_empty() {
        let homes = config.homes();
        return Factor {
            about: "data",
            weight: 0,
            why: if homes.is_empty() {
                "it keeps no data an image does not make again".to_owned()
            } else {
                format!(
                    "{} {} in memory, lost at every start",
                    crate::state::named(&homes),
                    if homes.len() == 1 { "lies" } else { "lie" }
                )
            },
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
/// others, the services it hosts. Empty where nobody depends on it.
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
/// on, or one that holds its site's backups (Q-337: a machine nobody depends
/// on needs no mirror; one others depend on, or that holds its site's
/// backups, does; the owner's rule of 2026-12-20). Empty where it is not
/// required.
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

/// Why no hub pulls a class's machines (Q-454), said once for every text
/// that says it: the finding `data-without-backup` and `atomos restore`'s
/// refusal, which follow [`backup`].
pub const CLASS_UNPULLED: &str =
    "whose machines no hub pulls, as they have no static address a hub reaches them at";

/// Why the machine is to be backed up, where the analysis requires it: it
/// keeps data on a pool -- what is lost with it is not made again by
/// building the image anew -- and is not its site's hub, whose own copy is
/// [`crate::warnings::BACKUPS_HELD_ONCE`]'s. None where it keeps none, or a
/// hub pulls it already -- never a class's machines, which have no static
/// address a hub reaches them at (Q-454): a class with a pool is required
/// a backup it cannot be given, and its finding says what a device lost
/// takes.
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

/// What is said of the project's CA root, which ends at `ends`, at `now`
/// -- both in seconds since 1970 (Q-485: "the CLI warns well before
/// expiry"): a finding where it ends within
/// [`crate::project::Trust::WARNED_DAYS`] days, or ended, saying
/// the day and how long it holds; none further off. Every machine's issuing
/// intermediate ends with it, and only an administrator makes another.
#[must_use]
pub fn ending_root(ends: i64, now: i64) -> Option<Warning> {
    const DAY: i64 = 24 * 60 * 60;
    if ends.saturating_sub(now) > crate::project::Trust::WARNED_DAYS * DAY {
        return None;
    }
    let day = atomos_vault::administrator::Day::of(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(ends.max(0).unsigned_abs()),
    );
    let said = if ends <= now {
        format!(
            "the project's CA root ended on {day}, and every machine's issuing intermediate \
             with it: no device takes what the machines serve with what they issue -- \
             `atomos key rotate ca-root` makes another, then every machine is built again"
        )
    } else {
        let when = match (ends - now) / DAY {
            0 => "within a day".to_owned(),
            1 => "in a day".to_owned(),
            days => format!("in {days} days"),
        };
        format!(
            "the project's CA root ends on {day} -- {when} -- and every machine's issuing \
             intermediate with it: `atomos key rotate ca-root` makes another, then every \
             machine is built again"
        )
    };
    Some(Warning::new(&crate::warnings::CA_ROOT_ENDING, said))
}

/// The organisation's authorities `authorities` that end within
/// [`crate::project::Trust::WARNED_DAYS`] of `now`, seconds since 1970, a
/// finding each, saying the day and how long it holds: the same warning,
/// its day said as [`ending_root`] says one, before the end as the
/// instance's root is given, on the build host
/// rather than on a machine, which never renews an authority it did not
/// make. (One that has ended is refused where the project is read.)
#[must_use]
pub fn ending_authorities(
    authorities: &[crate::project::authorities::Authority],
    now: i64,
) -> Vec<Warning> {
    const DAY: i64 = 24 * 60 * 60;
    authorities
        .iter()
        .filter(|authority| {
            authority.ends.saturating_sub(now) <= crate::project::Trust::WARNED_DAYS * DAY
        })
        .map(|authority| {
            let day = atomos_vault::administrator::Day::of(
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_secs(authority.ends.max(0).unsigned_abs()),
            );
            let when = match authority.ends.saturating_sub(now) / DAY {
                0 => "within a day".to_owned(),
                1 => "in a day".to_owned(),
                days => format!("in {days} days"),
            };
            Warning::new(
                &crate::warnings::AUTHORITY_ENDING,
                format!(
                    "{} (SHA-256 {}), the organisation's authority the project trusts for {}, \
                     ends on {day} -- {when}: name the authority that follows it in \
                     `authorities`, and build the machines again before then; on that day every \
                     certificate it signed is refused on them, the organisation's sites among \
                     them",
                    authority.name, authority.fingerprint, authority.domain
                ),
            )
        })
        .collect()
}

/// What is said of the project's machines whose issuing intermediates end
/// soon (decision 0392, REQ-VAULT-366): of `intermediates` -- each machine
/// with the moment its intermediate ends, in seconds since 1970, as its
/// certificate beside the project's keys holds it
/// ([`crate::schema::vault::issuing_file`]) -- every one that ends within
/// [`atomos_pki::authority::LAGGING_WITHIN`] days of `now`, a finding
/// each, saying the day and how long it holds; and once it ended, the
/// stronger finding that its NTS and its DNS over TLS stopped. Said by
/// `atomos validate` and `atomos build` of every machine of the project,
/// so that it reaches the administrators, not the router's journal alone:
/// the clients behind a router lose their names with it.
///
/// What it sees, and what not: the file holds the newest intermediate a
/// build of the machine made -- a build issues another in the last sixty
/// days of the one before (decision 0392 point 3) -- so it sees a machine
/// not built for sixty days, and never one built and never delivered,
/// whose router serves the older intermediate still. The router's own
/// keyring says its intermediate's end every day from thirty days before
/// in its journal, shipped where the project configures telemetry, which
/// sees both.
#[must_use]
pub fn ending_intermediates(intermediates: &[(String, i64)], now: i64) -> Vec<Warning> {
    const DAY: i64 = 24 * 60 * 60;
    let warned = atomos_pki::authority::LAGGING_WITHIN * DAY;
    intermediates
        .iter()
        .filter(|(_, ends)| ends.saturating_sub(now) <= warned)
        .map(|(machine, ends)| {
            let ends = *ends;
            let day = atomos_vault::administrator::Day::of(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(ends.max(0).unsigned_abs()),
            );
            if ends <= now {
                return Warning::new(
                    &crate::warnings::ISSUING_INTERMEDIATE_ENDED,
                    format!(
                        "machine {machine}'s issuing intermediate ended on {day}: its NTS and DNS \
                         over TLS stopped then, and the machines that ask it the time and their \
                         names go without until it is built and updated (decision 0392)"
                    ),
                );
            }
            let when = match (ends - now) / DAY {
                0 => "within a day".to_owned(),
                1 => "in a day".to_owned(),
                days => format!("in {days} days"),
            };
            Warning::new(
                &crate::warnings::ISSUING_INTERMEDIATE_ENDING,
                format!(
                    "machine {machine}'s issuing intermediate ends on {day} -- {when}: its NTS \
                     and DNS over TLS stop then unless it is built and updated before (decision \
                     0392)"
                ),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_catalogue::Severity;

    use super::{
        assess, ending_authorities, ending_intermediates, ending_root, lagging_host_certificates,
    };
    use crate::warnings::Warning;

    /// Verifies: REQ-CONFIG-731. Technique: partition. Oracle: specification.
    /// The data a machine keeps names its desktop's people's homes where it
    /// has no pool, and weighs them nothing: a desktop of one person and of
    /// two without a pool, one with, and a machine without a desktop or a
    /// pool, held to D-20261229-1348 (a home lies on a pool) and decision
    /// 0094 (without one, in memory, lost at every start): a home outlives
    /// no start, so no backup is asked of it ([`super::backup`]); and the
    /// row names the homes where a machine without them keeps no data.
    #[test]
    fn a_desktop_without_a_pool_says_its_homes_are_in_memory_and_weighs_them_nothing() {
        let config = |source: &str| {
            crate::recommended::on("domain: home.arpa\n", &format!("target: vm\n{source}"))
                .expect("the case reads")
        };
        let desk = "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
                    users: [ada]\n";
        let data = super::data(&config(desk));
        assert_eq!(
            (data.weight, data.why.as_str()),
            (0, "the home of ada lies in memory, lost at every start")
        );
        assert_eq!(super::backup(&config(desk)), None);
        // A second person named past the coherence check, which refuses one
        // until the login screen.
        let mut two = config(
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\n  - name: ben\n    \
             service: false\n    shell: /bin/bash\ndesktop:\n  users: [ada]\n",
        );
        let users = &mut two.desktop.as_mut().expect("a desktop").value.users;
        let mut ben = users[0].clone();
        ben.value = "ben".to_owned();
        users.push(ben);
        assert_eq!(
            super::data(&two).why,
            "the homes of ada and ben lie in memory, lost at every start"
        );
        assert_eq!(
            super::data(&config("")).why,
            "it keeps no data an image does not make again"
        );
        let pooled = super::data(&config(&format!(
            "{desk}pools:\n  - name: data\n    disks: 1\n    capacity: 8GiB\n    datasets:\n      \
             - name: home\n        path: /home\n"
        )));
        assert_eq!(
            (pooled.weight, pooled.why.as_str()),
            (1, "it keeps the pool data")
        );
    }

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

    #[test]
    fn the_cli_says_the_root_ends_from_the_day_its_machines_claim_fails() {
        // Technique: one boundary, two sayers. Oracle: Q-162's sixty days,
        // the threshold of `trust:root_lasts` (`-checkend` of that many
        // seconds) -- never the machines' intermediates' re-issue window.
        const DAY: i64 = 86_400;
        let now = 1_797_940_800;
        let claimed = crate::project::Trust::WARNED_DAYS * DAY;
        assert_eq!(claimed, 60 * DAY, "Q-162");
        assert!(ending_root(now + claimed, now).is_some());
        assert!(ending_root(now + claimed + 1, now).is_none());
    }

    #[test]
    fn the_root_is_said_to_end_from_two_months_before_and_once_it_has() {
        // Technique: boundary values around the sixty days, and the end
        // itself. Oracle: Q-485, "the CLI warns well before expiry".
        const DAY: i64 = 86_400;
        // 2026-12-22, noon.
        let now = 1_797_940_800;
        let said = |ends: i64| {
            ending_root(ends, now).map(|warning| format!("{}: {}", warning.id(), warning.text))
        };
        assert_eq!(said(now + 61 * DAY), None);
        assert_eq!(said(now + 60 * DAY + 1), None);
        assert_eq!(
            said(now + 60 * DAY).as_deref(),
            Some(
                "ca-root-ending: the project's CA root ends on 2027-02-20 -- in 60 days -- and \
                 every machine's issuing intermediate with it: `atomos key rotate ca-root` \
                 makes another, then every machine is built again"
            )
        );
        assert_eq!(
            said(now + DAY).as_deref(),
            Some(
                "ca-root-ending: the project's CA root ends on 2026-12-23 -- in a day -- and \
                 every machine's issuing intermediate with it: `atomos key rotate ca-root` \
                 makes another, then every machine is built again"
            )
        );
        assert_eq!(
            said(now + 1).as_deref(),
            Some(
                "ca-root-ending: the project's CA root ends on 2026-12-22 -- within a day -- \
                 and every machine's issuing intermediate with it: `atomos key rotate \
                 ca-root` makes another, then every machine is built again"
            )
        );
        assert_eq!(
            said(now).as_deref(),
            Some(
                "ca-root-ending: the project's CA root ended on 2026-12-22, and every machine's \
                 issuing intermediate with it: no device takes what the machines serve with \
                 what they issue -- `atomos key rotate ca-root` makes another, then every \
                 machine is built again"
            )
        );
    }

    /// Verifies: an organisation's authority within two months of its end
    /// is a finding, saying its day and how long it holds; one further off
    /// is none. Technique: boundary values of the sixty days and of the
    /// last day. Oracle: `Trust::WARNED_DAYS`, the instance's root's own
    /// warning.
    #[test]
    fn an_authority_within_two_months_of_its_end_is_a_finding_and_one_further_off_is_not() {
        const DAY: i64 = 86_400;
        // 2026-12-22, noon.
        let now = 1_797_940_800;
        let authority = |name: &str, ends: i64| crate::project::authorities::Authority {
            certificate: String::new(),
            name: name.to_owned(),
            fingerprint: "AB:CD".to_owned(),
            ends,
            domain: "office.example.com".to_owned(),
            names: vec!["office.example.com".to_owned()],
            entered: crate::error::Location { line: 3, column: 5 },
            constrained: None,
        };
        let said: Vec<String> = ending_authorities(
            &[
                authority("Far Root", now + 61 * DAY),
                authority("Near Root", now + 60 * DAY),
                authority("Next Root", now + DAY + 1),
                authority("Last Root", now + 1),
            ],
            now,
        )
        .iter()
        .map(|warning| format!("{}: {}", warning.id(), warning.text))
        .collect();
        let finding = |name: &str, day: &str, when: &str| {
            format!(
                "authority-ending: {name} (SHA-256 AB:CD), the organisation's authority the \
                 project trusts for office.example.com, ends on {day} -- {when}: name the \
                 authority that follows it in `authorities`, and build the machines again before \
                 then; on that day every certificate it signed is refused on them, the \
                 organisation's sites among them"
            )
        };
        assert_eq!(
            said,
            [
                finding("Near Root", "2027-02-20", "in 60 days"),
                finding("Next Root", "2026-12-23", "in a day"),
                finding("Last Root", "2026-12-22", "within a day"),
            ]
        );
    }

    /// Verifies: REQ-VAULT-366. Technique: boundary. Oracle: specification.
    ///
    /// A machine's issuing intermediate is said from thirty days before it
    /// ends -- thirty-one days off nothing, thirty and twenty-nine a
    /// warning with the day and the days left -- and once it ended as the
    /// stronger finding that its NTS and DNS over TLS stopped (decision
    /// 0392). The breaker: a warning from the root's sixty days, which
    /// would say it of every machine a month after each build, or the end
    /// said as one more warning of days left.
    #[test]
    fn a_machine_s_intermediate_is_said_from_thirty_days_before_and_once_it_ended() {
        const DAY: i64 = 86_400;
        // 2026-12-22, noon.
        let now = 1_797_940_800;
        let said: Vec<String> = ending_intermediates(
            &[
                ("files".to_owned(), now + 31 * DAY),
                ("gw".to_owned(), now + 30 * DAY),
                ("edge".to_owned(), now + 29 * DAY),
                ("desk".to_owned(), now - DAY),
            ],
            now,
        )
        .iter()
        .map(|warning| format!("{}: {}", warning.id(), warning.text))
        .collect();
        assert_eq!(
            said,
            [
                "issuing-intermediate-ending: machine gw's issuing intermediate ends on \
                 2027-01-21 -- in 30 days: its NTS and DNS over TLS stop then unless it is built \
                 and updated before (decision 0392)",
                "issuing-intermediate-ending: machine edge's issuing intermediate ends on \
                 2027-01-20 -- in 29 days: its NTS and DNS over TLS stop then unless it is built \
                 and updated before (decision 0392)",
                "issuing-intermediate-ended: machine desk's issuing intermediate ended on \
                 2026-12-21: its NTS and DNS over TLS stopped then, and the machines that ask it \
                 the time and their names go without until it is built and updated (decision \
                 0392)",
            ],
            "one finding for each machine within thirty days, by its day; none further off"
        );
        // The bound itself, a second either side, and the end's moment.
        let ids = |ends: i64| {
            ending_intermediates(&[("gw".to_owned(), ends)], now)
                .iter()
                .map(|warning| warning.id().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(now + 30 * DAY + 1), Vec::<String>::new());
        assert_eq!(ids(now + 1), ["issuing-intermediate-ending"]);
        assert_eq!(ids(now), ["issuing-intermediate-ended"]);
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
        assert_eq!(assessment.level, Severity::Low);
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
        assert_eq!(alone.level, Severity::Low);
        assert_eq!(alone.factors[0].why, "no network the internet reaches into");
    }

    /// The review's finding 4, as the coordinator ruled it on 2026-12-23:
    /// one machine's findings are weighed by their own impacts, so that the
    /// order a person sees says what to mend first -- on a gateway the
    /// internet reaches, a database answering the internet stands above a
    /// resolver that checks no signatures, both raised by the exposure.
    #[test]
    fn one_machine_s_findings_are_ordered_by_their_own_impacts() {
        let project =
            "  - name: home\n    range: 192.168.1.0/24\n    vlan: 10\ndomain: home.arpa\n";
        let gateway = "  - network: home\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                       149.112.112.112]\n  dnssec: false\nvault:\n  unlock: passphrase\n\
                       services:\n  - name: sessions\n    command: [/usr/bin/valkey-server]\n    \
                       speaks: [redis]\n    reachable_from: [uplink]\n";
        let config = machine(project, gateway);
        assert_eq!(assess(&config).level, Severity::High);
        let severity = |id: &str| {
            crate::warnings::of_the_configuration(&crate::expectations::Claimed::new(
                config.clone(),
            ))
            .into_iter()
            .find(|warning| warning.id() == id)
            .and_then(|warning| warning.severity)
        };
        // Critical and low of their own, each raised a step by the
        // exposure, against a household's tier.
        assert_eq!(severity("reached-from-the-internet"), Some(Severity::High));
        assert_eq!(severity("dns-without-dnssec"), Some(Severity::Low));
    }

    #[test]
    fn a_public_service_a_served_network_and_a_pool_add_up() {
        let network = "  - name: home\n    range: 192.168.1.0/24\n    vlan: 10\n";
        let project = format!("{network}domain: home.arpa\n");
        let home = "  - network: home\n    role: provider\ndns:\n  upstream: [9.9.9.9, \
                    149.112.112.112]\nvault:\n  unlock: passphrase\n";
        let public = "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
                      [https]\n    reachable_from: [uplink]\n";
        let pool = "pools:\n  - name: data\n    disks: 2\n    datasets:\n      - name: srv\n        \
                    path: /srv\n";

        let served = assess(&machine(&project, home));
        assert_eq!(served.level, Severity::Medium);
        assert_eq!(
            served.said(),
            "this machine's risk is medium: it serves home"
        );

        let tunnelled = assess(&machine(
            &format!(
                "{network}    wireguard:\n      peers:\n        - name: phone\n          \
                 address: 192.168.1.30\n          key: \
                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\ndomain: home.arpa\n"
            ),
            home,
        ));
        assert_eq!(tunnelled.level, Severity::Medium);
        assert_eq!(
            tunnelled.factors[0].why,
            "the internet reaches WireGuard alone"
        );

        let reached = assess(&machine(&project, &format!("{home}{public}")));
        assert_eq!(reached.level, Severity::High);
        let said = reached.said();
        assert!(
            said.contains("the internet reaches") && said.contains(" on tcp/443"),
            "{said}"
        );

        let all = assess(&machine(&project, &format!("{home}{public}{pool}")));
        assert_eq!(all.level, Severity::Critical);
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
                "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
                 [https]\n    reachable_from: [{from}]\n"
            )
        };
        assert_eq!(
            assess(&ordered(&web("dsl"))).factors[0].why,
            "the internet reaches service web (https), which this file asked for on tcp/443"
        );
        assert_eq!(
            assess(&ordered(&web("uplink, dsl"))).factors[0].why,
            "the internet reaches service web (https), which this file asked for on tcp/443"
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
                "services:\n  - name: web\n    command: [/usr/sbin/nginx]\n    speaks: \
                 [https]\n    reachable_from: [",
            );
            own.push_str(if exposed { "uplink" } else { "home" });
            own.push_str("]\n");
        }
        if pooled {
            own.push_str("pools:\n  - name: data\n    disks: 2\n");
            if holding {
                own.push_str("    holds: [backups]\n");
            }
            own.push_str("    datasets:\n      - name: srv\n        path: /srv\n");
        }
        machine(&project, &own)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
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

    /// Boundary values of the European Commission's tiers (Recommendation
    /// 2003/361/EC, Annex, Article 2): 9 and 10, 49 and 50, 249 and 250.
    #[test]
    fn a_count_falls_in_the_recommendation_s_tier_at_its_boundaries() {
        use super::Tier;
        for (count, tier) in [
            (0, Tier::Micro),
            (9, Tier::Micro),
            (10, Tier::Small),
            (49, Tier::Small),
            (50, Tier::Medium),
            (249, Tier::Medium),
            (250, Tier::Large),
            (u64::MAX, Tier::Large),
        ] {
            assert_eq!(Tier::of(count), tier, "{count}");
        }
        assert_eq!(
            Tier::ALL.map(Tier::word),
            ["micro", "small", "medium-sized", "large"]
        );
        // The greater of people and machines.
        let scale = super::Scale {
            people: 3,
            machines: 60,
        };
        assert_eq!(scale.tier(), Tier::Medium);
        assert_eq!(scale.said(), "3 people at its sites and 60 machines");
        assert_eq!(
            super::Scale {
                people: 1,
                machines: 1
            }
            .said(),
            "1 person at its sites and 1 machine"
        );
        assert_eq!(super::Scale::default().tier(), Tier::Micro);
    }

    /// The matrix's corners, as NIST SP 800-30's table reads: little at
    /// stake for few is low, much for many critical, and a household's
    /// finding of the greatest impact high at most.
    #[test]
    fn the_matrix_s_corners_are_the_specification_s() {
        use super::{Tier, severity};
        assert_eq!(severity(Severity::Low, Tier::Micro), Severity::Low);
        assert_eq!(
            severity(Severity::Critical, Tier::Large),
            Severity::Critical
        );
        assert_eq!(severity(Severity::Critical, Tier::Micro), Severity::High);
        assert_eq!(severity(Severity::Low, Tier::Large), Severity::Medium);
    }

    /// A medium-sized enterprise's column, which no finding weighed only
    /// from the large tier reaches: each impact at its own step or one
    /// above, never below, so that what is at stake for fifty to 249
    /// people is never said as less than it is.
    #[test]
    fn a_medium_sized_project_weighs_each_impact_at_its_column() {
        use super::{Tier, severity};
        assert_eq!(
            Severity::ALL.map(|impact| severity(impact, Tier::Medium)),
            [
                Severity::Medium,
                Severity::Medium,
                Severity::High,
                Severity::Critical
            ]
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (Q-617, the brief's metamorphic relation): a finding's
        /// severity never falls as its impact or its scale rises.
        #[test]
        fn a_severity_is_monotone_in_impact_and_in_scale(
            impact in 0..4_usize, raised in 0..4_usize, tier in 0..4_usize, grown in 0..4_usize,
        ) {
            use super::{Tier, severity};
            let (low, high) = (impact.min(raised), impact.max(raised));
            let (small, large) = (tier.min(grown), tier.max(grown));
            let at = |impact: usize, tier: usize| severity(Severity::ALL[impact], Tier::ALL[tier]);
            proptest::prop_assert!(at(low, small) <= at(high, small));
            proptest::prop_assert!(at(low, small) <= at(low, large));
            proptest::prop_assert!(at(low, small) <= at(high, large));
        }

        /// Metamorphic (Q-617): raising a machine's exposure -- a public
        /// service, a network it serves, a pool -- never lowers the severity
        /// of a finding it raised before, and every finding of its
        /// configuration is weighed.
        #[test]
        fn raising_exposure_never_lowers_a_finding_s_severity(
            serves: bool, hosts: bool, exposed: bool, pooled: bool,
        ) {
            let weighed = |config: &crate::schema::Config| {
                crate::warnings::of_the_configuration(&crate::expectations::Claimed::new(config.clone()))
                    .into_iter()
                    .map(|warning| (warning.id(), warning.subject.clone(), warning.severity))
                    .collect::<Vec<_>>()
            };
            let before = weighed(&circumstanced((serves, hosts, false), (pooled, false)));
            let after = weighed(&circumstanced((serves, hosts, exposed && hosts), (pooled, false)));
            for (id, subject, severity) in &before {
                proptest::prop_assert_eq!(
                    severity.is_some(),
                    crate::warnings::entry(id).is_some_and(|entry| entry.impact.is_some()),
                    "{} weighed exactly where it is held", id
                );
                if let Some((_, _, now)) = after.iter().find(|(other, of, _)| other == id && of == subject) {
                    proptest::prop_assert!(now >= severity, "{id}: {severity:?} to {now:?}");
                }
            }
        }

        /// Property (the coordinator's ruling of 2026-12-23 on the review's
        /// finding 4): a machine's exposure raises a finding's own impact
        /// and never lowers it, a greater impact is never raised to less
        /// than a smaller one -- so that the order of one machine's
        /// findings, what to mend first, is their own impacts' -- and an
        /// exposure below high raises nothing.
        #[test]
        fn exposure_raises_an_impact_and_keeps_the_order_of_impacts(
            impact in 0..4_usize, greater in 0..4_usize, exposure in 0..4_usize, more in 0..4_usize,
        ) {
            use super::exposed;
            let (small, large) = (impact.min(greater), impact.max(greater));
            let (less, most) = (exposure.min(more), exposure.max(more));
            let at = |impact: usize, exposure: usize| exposed(Severity::ALL[impact], Severity::ALL[exposure]);
            proptest::prop_assert!(at(small, less) >= Severity::ALL[small]);
            proptest::prop_assert!(at(small, less) <= at(large, less));
            proptest::prop_assert!(at(small, less) <= at(small, most));
            if Severity::ALL[most] < Severity::High {
                proptest::prop_assert_eq!(at(large, most), Severity::ALL[large]);
            }
        }
    }

    /// Partition of exposure at its boundary: high raises each impact one
    /// step, critical at most; medium none.
    #[test]
    fn exposure_of_high_raises_each_impact_one_step() {
        use super::exposed;
        assert_eq!(
            Severity::ALL.map(|impact| exposed(impact, Severity::High)),
            [
                Severity::Medium,
                Severity::High,
                Severity::Critical,
                Severity::Critical
            ]
        );
        assert_eq!(
            Severity::ALL.map(|impact| exposed(impact, Severity::Medium)),
            Severity::ALL
        );
    }

    /// The analysis weighs each held finding of a configuration once, by
    /// its entry's own impact, keeps a severity a finding was raised with
    /// (a sole owner's), and weighs nothing that is not held.
    #[test]
    fn a_finding_raised_with_its_severity_keeps_it() {
        let config = machine("", "");
        let judged = super::judged(
            &config,
            vec![
                Warning::held(&crate::warnings::ROOT_OVER_SSH, "ssh.users: root", "root"),
                Warning::held(&crate::warnings::ROOT_OVER_SSH, "ssh.users: root", "root")
                    .weighed(Severity::Critical),
                Warning::held(
                    &crate::warnings::DNS_WITHOUT_DNSSEC,
                    "dns.dnssec: false",
                    "unchecked",
                ),
                Warning::new(&crate::warnings::RESOLVER_SILENT_FROM_HERE, "silent"),
            ],
        );
        // A household's machine the internet reaches nothing of: root's
        // own impact, high, against a micro project is medium; the
        // resolver's, low, low; information none.
        assert_eq!(
            judged
                .iter()
                .map(|warning| warning.severity)
                .collect::<Vec<_>>(),
            [
                Some(Severity::Medium),
                Some(Severity::Critical),
                Some(Severity::Low),
                None
            ]
        );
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
