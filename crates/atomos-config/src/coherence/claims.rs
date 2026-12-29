// SPDX-License-Identifier: Apache-2.0

//! What the file's blocks claim, and the one judgement over those claims
//! (decision 0276 points 1, 4 and 6; roadmap M3.167): each copy, mount,
//! dataset, service and `WireGuard` access, each path the file's blocks
//! generate, and what atomos does of its own accord beside them -- the
//! files every image has, its programs behind their openings, the
//! filesystems the kernel mounts fresh at every boot -- as claims of
//! decision 0275's vocabulary, judged once by
//! [`atomos_composition::judge`]. The checks of the file's copies, ports
//! and accesses are queries over its findings ([`super`]), so that one
//! relation is said once, whatever block meets whatever other. The
//! queries are of class P (decision 0279): the file's claims held to the
//! judgement's specification (REQ-RESOURCE-44 to -50), never a scan for a
//! text.
//!
//! What each block claims, and how live (decision 0276 point 3):
//!
//! | Block | Party | Claim | Liveness |
//! |---|---|---|---|
//! | a copy (`files`) | the person | its path, taken over from atomos where it `replaces_atomos` | in the tree |
//! | a path a block of the file generates (`hostname`, `timezone`, `keyboard`, `locale`, `name`, `description`) | the person | the path | in the tree |
//! | a file every image has (the firewall's ruleset, the time service's configuration) | atomos | the path | in the tree |
//! | a filesystem mounted by its identity (`mounts`), a pool's dataset | the person | everything at and below its path | at every boot |
//! | a filesystem the kernel mounts fresh (`/proc`, `/sys`, `/dev`, `/run`, `/tmp`) | atomos | everything at and below it | at every boot |
//! | a service's port | the person | the port on every address of both families | running |
//! | a `WireGuard` access's port | the person | its UDP port, likewise | running |
//! | an opening of atomos's own program | atomos | its port, likewise | running |
//! | an aggregate atomos composes on every image from a directory its program reads whole ([`FRAGMENTS`]) | atomos | the aggregate | in the tree |
//! | a copy into such a directory | the person | the aggregate, only bounded: what the file changes in it is no object atomos can name | in the tree |
//!
//! A port is claimed as bound on every address of both families, on no
//! device and sharing nothing (REQ-RESOURCE-22), since a service, an
//! access and atomos's openings say a port and nothing more. A copy of a
//! whole tree claims its destination's path alone, as the copy's own
//! checks read it.

use std::cmp::Ordering;

use atomos_composition::{Claim, Claimed, Finding, Liveness, Outcome, Party, judge};
use atomos_objects::{Aggregate, Core, NormalPath, Object};

use crate::error::{Error, Invalid};
use crate::openings::{Of, Opening};
use crate::schema::firewall::Port;
use crate::schema::mounts::Mount;
use crate::schema::services::Service;
use crate::schema::storage::{Dataset, Pool};
use crate::schema::wireguard::WireGuard;
use crate::schema::{Config, FileCopy, at as location};

/// Who in the file, or of atomos, makes a claim -- a finding's root cause --
/// with the block it is, so that a query reads the block from its finding.
/// Two holders are one where they are the same block: compared by their
/// kind and place in the file, never by their content.
#[derive(Debug, Clone)]
pub(super) enum Holder<'a> {
    /// The copy `files[n]`.
    Copy(usize, &'a FileCopy),
    /// What writes a path a block of the file generates, or every image
    /// has, by the block a person reads of it ([`generated`]).
    Generated(&'static str),
    /// A filesystem mounted over the tree at every boot.
    Mounted(Cover<'a>),
    /// The service `services[n]`.
    Service(usize, &'a Service),
    /// The `WireGuard` access `wireguard[n]`.
    Access(usize, &'a WireGuard),
    /// The program of atomos's behind an opening, by what the opening is
    /// for ([`program`]).
    Opening(Of),
    /// What composes an aggregate of atomos's, by its row of [`FRAGMENTS`].
    Composed(usize),
}

/// A filesystem mounted over the tree at every boot.
#[derive(Debug, Clone, Copy)]
pub(super) enum Cover<'a> {
    /// The filesystem `mounts[n]`, mounted by its identity.
    Identity(usize, &'a Mount),
    /// A dataset of a pool, the `n`th the file declares.
    Dataset(usize, &'a Pool, &'a Dataset),
    /// A filesystem the kernel mounts fresh, by its path.
    Kernel(&'static str),
}

impl Holder<'_> {
    /// Its kind, in the order holders are compared, and its place among
    /// its kind's.
    fn place(&self) -> (u8, usize, &str) {
        match self {
            Self::Copy(index, _) => (0, *index, ""),
            Self::Generated(field) => (1, 0, field),
            Self::Mounted(Cover::Identity(index, _)) => (2, *index, ""),
            Self::Mounted(Cover::Dataset(index, _, _)) => (3, *index, ""),
            Self::Mounted(Cover::Kernel(root)) => (4, 0, root),
            Self::Service(index, _) => (5, *index, ""),
            Self::Access(index, _) => (6, *index, ""),
            Self::Opening(_) => (7, 0, ""),
            Self::Composed(row) => (8, *row, ""),
        }
    }
}

impl Ord for Holder<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.place()
            .cmp(&other.place())
            .then_with(|| match (self, other) {
                (Self::Opening(of), Self::Opening(another)) => of.cmp(another),
                _ => Ordering::Equal,
            })
    }
}

impl PartialOrd for Holder<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Holder<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Holder<'_> {}

/// The file's claims judged: what the queries read.
pub(super) struct Judged<'a> {
    /// Every opening of the machine's firewall.
    pub(super) openings: Vec<Opening>,
    /// The judgement's findings.
    pub(super) findings: Vec<Finding<Holder<'a>>>,
}

impl<'a> Judged<'a> {
    /// The holders that contradict `one`, with their findings.
    pub(super) fn contradicting<'b>(
        &'b self,
        one: &Holder<'a>,
    ) -> impl Iterator<Item = (&'b Holder<'a>, &'b Finding<Holder<'a>>)> + use<'a, 'b> {
        let one = one.clone();
        self.findings
            .iter()
            .filter(|finding| finding.outcome == Outcome::Contradiction)
            .filter_map(move |finding| {
                if finding.subject == one {
                    Some((&finding.other, finding))
                } else if finding.other == one {
                    Some((&finding.subject, finding))
                } else {
                    None
                }
            })
    }
}

/// The filesystems the kernel mounts fresh at every boot, over whatever
/// the image holds there.
pub(super) const KERNEL_MOUNTS: &[&str] = &["/proc", "/sys", "/dev", "/run", "/tmp"];

/// A path a block of the file generates, or every image has.
pub(super) struct Written {
    /// The path.
    pub(super) path: &'static str,
    /// The block a person reads of what writes it.
    pub(super) field: &'static str,
    /// Whose it is: the person's where the file asks for it, atomos's where
    /// every image has it.
    pub(super) party: Party,
    /// The block's line, where it has one.
    pub(super) line: Option<u64>,
}

/// The paths the file's blocks generate, and the files every image has.
pub(super) fn generated(config: &Config) -> Vec<Written> {
    let line =
        |spanned: Option<&atomos_yaml::Spanned<String>>| spanned.map(|value| value.defined.line());
    let person = |path, field, line| Written {
        path,
        field,
        party: Party::Person,
        line,
    };
    let named = Some(config.name.defined.line());
    let mut out = vec![
        person("/etc/hostname", "hostname", line(config.hostname.as_ref())),
        person("/etc/hosts", "hostname", line(config.hostname.as_ref())),
        person("/etc/localtime", "timezone", line(Some(&config.timezone))),
        person(
            "/etc/default/keyboard",
            "keyboard",
            line(Some(&config.keyboard)),
        ),
        person(
            "/etc/vconsole.conf",
            "keyboard",
            line(Some(&config.keyboard)),
        ),
        person("/etc/locale.conf", "locale", line(Some(&config.locale))),
        person("/usr/lib/os-release", "name", named),
        person("/etc/os-release", "name", named),
        person("/etc/machine-id", "name", named),
        // What every image has whatever the configuration says. The build
        // refuses any other path two steps both write; these are the ones
        // worth refusing before anything is built. What lives where the
        // hardening does -- sshd's, sysctl's and modprobe's directories --
        // is refused before this, with the rest of those places (Q-099).
        Written {
            path: crate::schema::firewall::RULESET_FILE,
            field: "firewall",
            party: Party::Atomos,
            line: None,
        },
        // The time service's file, which every image carries (decision
        // 0207).
        Written {
            path: atomos_time_interface::CONFIGURATION,
            field: "time",
            party: Party::Atomos,
            line: None,
        },
    ];
    out.extend(config.description.as_ref().map(|description| {
        person(
            "/etc/machine-info",
            "description",
            Some(description.defined.line()),
        )
    }));
    out
}

/// The aggregates atomos composes on every image, each from the
/// directories its program reads every file of (decision 0276 point 2): a
/// file a copy lays in one is read beside what atomos composes, so that it
/// changes what atomos vouches for by what no object of atomos's names --
/// an unknown, held until acknowledged (decision 0276 point 6; roadmap
/// M3.164). Linux-PAM reads a service's stack from `/etc/pam.d`, and from
/// `/usr/lib/pam.d` where `/etc` has none (`pam.d(5)`); the system bus's
/// broker compiles every file of both its policy directories, as
/// dbus-daemon's `system.conf` includes them (roadmap M22.37).
pub(super) const FRAGMENTS: &[(Aggregate, &[&str])] = &[
    (Aggregate::Pam, &["/etc/pam.d", "/usr/lib/pam.d"]),
    (
        Aggregate::BusPolicy,
        &["/etc/dbus-1/system.d", "/usr/share/dbus-1/system.d"],
    ),
];

/// Each aggregate of [`FRAGMENTS`] and its directories, each in its normal
/// form; a test holds every one to reading as one.
fn fragment_directories() -> Vec<(Aggregate, Vec<NormalPath>)> {
    FRAGMENTS
        .iter()
        .map(|(aggregate, directories)| {
            (
                aggregate.clone(),
                directories
                    .iter()
                    .filter_map(|directory| NormalPath::read(directory).ok())
                    .collect(),
            )
        })
        .collect()
}

/// What a copy's claim on an aggregate sets: one more file its program
/// reads beside the others, which two copies share.
const A_FRAGMENT: &str = "a fragment";

/// What an opening's program is: an opening for one peer's address is
/// still the one program's (the backup's endpoint, a pair's failover, a
/// cluster's ports), so that two openings of it are one claimant.
pub(super) fn program(of: &Of) -> Of {
    match of {
        Of::Backup(_) => Of::Backup(String::new()),
        Of::Failover(_) => Of::Failover(String::new()),
        Of::Cluster(_) => Of::Cluster(String::new()),
        other => other.clone(),
    }
}

/// The file's claims, judged.
///
/// # Errors
///
/// [`Error::Invalid`] for a path of a copy or a dataset that names no
/// object of the system tree: one with a control character, which level
/// one's form of such a path does not refuse.
pub(super) fn judged<'a>(path: &str, config: &'a Config) -> Result<Judged<'a>, Error> {
    let openings = crate::openings::openings(config);
    let mut claims = paths(path, config)?;
    claims.extend(ports(config, &openings));
    let findings = judge(&claims, &Core::atomos());
    Ok(Judged { openings, findings })
}

/// Everything at and below the path the field `field` of the file `path`
/// holds.
fn subtree_at(
    path: &str,
    value: &atomos_yaml::Spanned<String>,
    field: &str,
) -> Result<Object, Error> {
    normal_at(path, value, field).map(Object::Subtree)
}

/// The path the field `field` of the file `path` holds, in its normal
/// form.
fn normal_at(
    path: &str,
    value: &atomos_yaml::Spanned<String>,
    field: &str,
) -> Result<NormalPath, Error> {
    NormalPath::read(&value.value).map_err(|refused| {
        Invalid {
            path: path.to_owned(),
            location: location(value),
            field: field.to_owned(),
            problem: "a path that names no file of the system".to_owned(),
            expected: "an absolute path of printable characters".to_owned(),
            found: format!("{:?}", value.value),
            remedy: format!("{}: the path cannot be told apart", refused.why),
        }
        .at()
    })
}

/// The claims on paths: the copies, what the file's blocks generate and
/// every image has, the mounts, the datasets and the kernel's filesystems.
fn paths<'a>(path: &str, config: &'a Config) -> Result<Vec<Claimed<Holder<'a>>>, Error> {
    let mut claims = Vec::new();
    let fragments = fragment_directories();
    for (index, copy) in config.files.iter().enumerate() {
        let at = normal_at(path, &copy.to, "files.to")?;
        let claimed = Claimed::new(
            Holder::Copy(index, copy),
            Party::Person,
            Claim::Exclusive(Object::Path(at.clone())),
            Liveness::Present,
        );
        claims.push(if copy.replaces_atomos() {
            claimed.taking_over()
        } else {
            claimed
        });
        for (aggregate, directories) in &fragments {
            // A file laid in one of the directories, or a tree laid where
            // one of them lies within.
            if directories
                .iter()
                .any(|directory| at.within(directory) || directory.within(&at))
            {
                claims.push(
                    Claimed::new(
                        Holder::Copy(index, copy),
                        Party::Person,
                        Claim::Exclusive(Object::Aggregate(aggregate.clone())),
                        Liveness::Present,
                    )
                    .valued(A_FRAGMENT)
                    .bounded(),
                );
            }
        }
    }
    for (row, (aggregate, _)) in FRAGMENTS.iter().enumerate() {
        claims.push(Claimed::new(
            Holder::Composed(row),
            Party::Atomos,
            Claim::Exclusive(Object::Aggregate(aggregate.clone())),
            Liveness::Present,
        ));
    }
    for written in generated(config) {
        claims.extend(NormalPath::read(written.path).map(|normal| {
            Claimed::new(
                Holder::Generated(written.field),
                written.party,
                Claim::Exclusive(Object::Path(normal)),
                Liveness::Present,
            )
        }));
    }
    let mounted = |cover, object| {
        Claimed::new(
            Holder::Mounted(cover),
            match cover {
                Cover::Kernel(_) => Party::Atomos,
                Cover::Identity(..) | Cover::Dataset(..) => Party::Person,
            },
            Claim::Exclusive(object),
            Liveness::AtBoot,
        )
    };
    for (index, mount) in config.mounts.iter().enumerate() {
        claims.push(mounted(
            Cover::Identity(index, mount),
            subtree_at(path, &mount.path, "mounts.path")?,
        ));
    }
    let datasets = config
        .pools
        .iter()
        .flat_map(|pool| pool.datasets.iter().map(move |dataset| (pool, dataset)));
    for (index, (pool, dataset)) in datasets.enumerate() {
        claims.push(mounted(
            Cover::Dataset(index, pool, dataset),
            subtree_at(path, &dataset.path, crate::schema::storage::DATASET_PATH)?,
        ));
    }
    for root in KERNEL_MOUNTS {
        claims.extend(
            NormalPath::read(root)
                .map(|normal| mounted(Cover::Kernel(root), Object::Subtree(normal))),
        );
    }
    Ok(claims)
}

/// The claims on ports: each service's, each access's, and each of
/// atomos's programs' behind its openings -- a service's and an access's
/// openings are their own blocks' claims.
fn ports<'a>(config: &'a Config, openings: &[Opening]) -> Vec<Claimed<Holder<'a>>> {
    let listen = |holder: Holder<'a>, party, port: Port| {
        port.socket().map(|socket| {
            Claimed::new(
                holder,
                party,
                Claim::Exclusive(Object::Listen(socket)),
                Liveness::Running,
            )
        })
    };
    let mut claims = Vec::new();
    for (index, service) in config.services.iter().enumerate() {
        claims.extend(
            service.ports().filter_map(|(port, _)| {
                listen(Holder::Service(index, service), Party::Person, port)
            }),
        );
    }
    for (index, access) in config.wireguard.iter().enumerate() {
        claims.extend(listen(
            Holder::Access(index, access),
            Party::Person,
            Port::udp(access.port_or_default()),
        ));
    }
    claims.extend(
        openings
            .iter()
            .filter(|opening| !matches!(opening.of(), Of::Service(_) | Of::WireGuard(_)))
            .filter_map(|opening| {
                listen(
                    Holder::Opening(program(opening.of())),
                    Party::Atomos,
                    Port {
                        protocol: opening.protocol(),
                        number: opening.port(),
                    },
                )
            }),
    );
    claims
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_composition::{Outcome, Resolution};
    use atomos_objects::{NormalPath, Object};

    use super::{FRAGMENTS, Holder, KERNEL_MOUNTS, fragment_directories, judged};

    /// Verifies: REQ-RESOURCE-50. Technique: exhaustive over the kernel's
    /// filesystems. Oracle: specification (decision 0275's spelling of an
    /// object, REQ-RESOURCE-1) -- each is a subtree in its one spelling.
    #[test]
    fn the_kernel_s_filesystems_are_objects_in_their_one_spelling() {
        for root in KERNEL_MOUNTS {
            let text = format!("path:{root}/");
            let object = Object::read(&text)
                .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)));
            assert_eq!(object.to_string(), text);
        }
    }

    /// Verifies: REQ-RESOURCE-72. Technique: partition -- the directories
    /// each aggregate is composed from. Oracle: [`NormalPath`]'s grammar,
    /// which each must read by for a copy into it to be told.
    #[test]
    fn every_directory_an_aggregate_is_composed_from_is_a_path() {
        for (_, directories) in FRAGMENTS {
            for directory in *directories {
                assert!(NormalPath::read(directory).is_ok(), "{directory}");
            }
        }
        assert_eq!(fragment_directories().len(), FRAGMENTS.len());
    }

    /// Verifies: REQ-RESOURCE-72. Technique: partition -- a copy into each
    /// directory an aggregate of atomos's is composed from, a second copy
    /// into one of them, a tree laid where one of them lies within, and a
    /// copy elsewhere. Oracle: decision 0276
    /// points 2 and 6 (a fragment the owner did not compose changes its
    /// aggregate; what it changes cannot be derived, an unknown held until
    /// acknowledged), `pam.d(5)` and the broker's policy directories
    /// (roadmap M22.37).
    #[test]
    fn a_copy_into_a_directory_atomos_composes_an_aggregate_from_is_an_unknown() {
        let config = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\nfiles:\n  - from: \
             ./a\n    to: /etc/pam.d/mine\n  - from: ./b\n    to: \
             /usr/share/dbus-1/system.d/mine.conf\n  - from: ./c\n    to: /usr/lib/pam.d/other\n  \
             - from: ./d\n    to: /etc/motd\n  - from: ./e\n    to: /etc/dbus-1\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let judged = judged("gw.atomos.yaml", &config)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let unknowns: Vec<(usize, String, usize)> = judged
            .findings
            .iter()
            .filter_map(|finding| match (&finding.subject, &finding.other) {
                (Holder::Copy(index, _), Holder::Composed(row)) => {
                    assert_eq!(finding.outcome, Outcome::Unknown);
                    assert_eq!(
                        finding.resolutions,
                        BTreeSet::from([Resolution::Acknowledge, Resolution::GiveUp])
                    );
                    let objects: Vec<String> = finding
                        .objects
                        .iter()
                        .map(|(object, _)| object.to_string())
                        .collect();
                    Some((*index, objects.join(" "), *row))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            unknowns,
            vec![
                (0, "aggregate:pam".to_owned(), 0),
                (1, "aggregate:bus-policy".to_owned(), 1),
                (2, "aggregate:pam".to_owned(), 0),
                (4, "aggregate:bus-policy".to_owned(), 1),
            ]
        );
        assert!(
            judged.findings.iter().all(|finding| !matches!(
                (&finding.subject, &finding.other),
                (Holder::Copy(..), Holder::Copy(..))
            )),
            "two fragments share their directory"
        );
    }

    /// Verifies: REQ-RESOURCE-49. Technique: scenario, a gateway that
    /// serves its network -- the resolver, DHCP, the clock, the files
    /// every image has and the kernel's filesystems all atomos's. Oracle:
    /// specification (the coordinator's ruling on the review of block
    /// conflictalgebra, finding 7: two of atomos's own holders clash
    /// nowhere in what atomos builds) -- of all the judgement finds there,
    /// nothing is atomos's defect.
    #[test]
    fn atomos_s_own_holders_on_a_gateway_meet_nowhere() {
        let config = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 10.0.0.0/24\n    vlan: 10\n    \
             dhcp: 10.0.0.100-10.0.0.200\n  - name: uplink\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - \
             network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let judged = judged("gw.atomos.yaml", &config)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        // Atomos's programs answer there: the resolver over UDP and TCP,
        // DHCP, the clock.
        assert!(judged.openings.len() >= 4, "{:?}", judged.openings);
        let defects: Vec<_> = judged
            .findings
            .iter()
            .filter(|finding| finding.is_atomos_s_defect())
            .map(|finding| (finding.outcome, finding.objects.clone()))
            .collect();
        assert_eq!(defects, Vec::new());
    }
}
