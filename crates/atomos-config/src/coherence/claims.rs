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
//! | a link's port the project file writes (`links.port`) | the person | its UDP port, likewise | running |
//! | an opening of atomos's own program, a link's port its name leads to among them | atomos | its port, likewise | running |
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

use super::known;
use crate::conflicts::{Conflict, RecordedClaim, Side};
use crate::error::{Anchor, Contradiction, Error, Invalid, Location};
use crate::expectations::Origin;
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

impl Holder<'_> {
    /// It as a side of a conflict of party `party` claiming `object` (decision
    /// 0276 point 6): its holder as a person reads it and the field and line
    /// that make it, where a line of the file does -- an opening of atomos's
    /// by what it is for, the one of its program that answers on `object`,
    /// and the line that asks atomos to run it ([`super::services::whose`])
    /// -- the why-path's step in the file.
    pub(crate) fn side(
        &self,
        config: &Config,
        openings: &[Opening],
        (party, object): (Party, Option<&Object>),
    ) -> Side {
        let at =
            |value: &atomos_yaml::Spanned<String>, field: &str| Some(Origin::placed(field, value));
        let (holder, origin) = match self {
            Self::Copy(_, copy) => (
                format!("the copy to {}", copy.to.value),
                at(&copy.to, "files.to"),
            ),
            Self::Generated(field) => (
                if party == Party::Atomos {
                    format!("atomos's {field}")
                } else {
                    format!("what `{field}` generates")
                },
                generated(config)
                    .into_iter()
                    .find(|written| written.field == *field)
                    .and_then(|written| written.place)
                    .map(|at| Origin::at(field, at)),
            ),
            Self::Mounted(Cover::Identity(_, mount)) => (
                format!("the mount at {}", mount.path.value),
                at(&mount.path, "mounts.path"),
            ),
            Self::Mounted(Cover::Dataset(_, pool, dataset)) => (
                format!(
                    "the dataset {} of pool {}",
                    dataset.name.value, pool.name.value
                ),
                at(&dataset.path, crate::schema::storage::DATASET_PATH),
            ),
            Self::Mounted(Cover::Kernel(root)) => (
                format!("the kernel's {root}, mounted fresh at every boot"),
                None,
            ),
            Self::Service(_, service) => (
                format!("the service {}", service.name.value),
                at(&service.name, "services.name"),
            ),
            Self::Access(_, access) => (
                format!("the WireGuard access of {}", access.network.value),
                at(&access.network, "wireguard.network"),
            ),
            // Every opening holder is one of `openings`' programs, and its
            // claim one of that program's openings' sockets.
            Self::Opening(of) => openings
                .iter()
                .filter(|opening| program(opening.of()) == *of)
                .find(|opening| object.is_none_or(|object| answers_on(opening, object)))
                .map_or_default(|opening| {
                    (
                        opening.because().to_owned(),
                        super::services::whose(config, opening).map(|anchor| {
                            if anchor.file.is_some() {
                                Origin::in_the_project(&anchor.field, Some(anchor.location))
                            } else {
                                Origin::at(&anchor.field, anchor.location)
                            }
                        }),
                    )
                }),
            Self::Composed(row) => (
                FRAGMENTS.get(*row).map_or_default(|(aggregate, _)| {
                    format!(
                        "what atomos composes of {}",
                        Object::Aggregate(aggregate.clone())
                    )
                }),
                None,
            ),
        };
        Side {
            party,
            holder,
            // A value the file does not write -- a default, written at no
            // line -- has no step in the file.
            origin: origin.filter(|origin| origin.place().is_some()),
        }
    }
}

/// The file's claims judged: what the queries read.
pub(super) struct Judged<'a> {
    /// Every opening of the machine's firewall.
    pub(super) openings: Vec<Opening>,
    /// Every claim judged.
    pub(super) claims: Vec<Claimed<Holder<'a>>>,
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

    /// `finding` as the one [`Conflict`] every command says it by, its
    /// holders said as their sides ([`Holder::side`]).
    pub(super) fn conflict(&self, config: &Config, finding: &Finding<Holder<'a>>) -> Conflict {
        Conflict::of(finding, |holder, party, object| {
            holder.side(config, &self.openings, (party, object))
        })
    }
}

/// The refusal of `conflict` by a check of `validate`: one text and one
/// why-path whichever command says it -- its problem the conflict's
/// ([`Conflict::problem`]), its help the check's `remedy` for its cause and
/// then the conflict's ways out ([`Conflict::ways_out`]) -- at the lines
/// the check points at.
pub(super) fn refused(
    path: &str,
    conflict: &Conflict,
    primary: Anchor,
    related: Vec<Anchor>,
    remedy: &str,
) -> Error {
    Contradiction {
        path: path.to_owned(),
        problem: conflict.problem(),
        primary,
        related,
        remedy: conflict
            .ways_out()
            .map_or_else(|| remedy.to_owned(), |ways| format!("{remedy} -- {ways}")),
    }
    .at()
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
    /// The block's place, where it was read at all.
    pub(super) place: Option<Location>,
}

/// The paths the file's blocks generate, and the files every image has.
pub(super) fn generated(config: &Config) -> Vec<Written> {
    let person = |path, field, place| Written {
        path,
        field,
        party: Party::Person,
        place,
    };
    let named = known(Some(&config.name));
    let mut out = vec![
        person("/etc/hostname", "hostname", known(config.hostname.as_ref())),
        person("/etc/hosts", "hostname", known(config.hostname.as_ref())),
        person("/etc/localtime", "timezone", known(Some(&config.timezone))),
        person(
            "/etc/default/keyboard",
            "keyboard",
            known(Some(&config.keyboard)),
        ),
        person(
            "/etc/vconsole.conf",
            "keyboard",
            known(Some(&config.keyboard)),
        ),
        person("/etc/locale.conf", "locale", known(Some(&config.locale))),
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
            place: None,
        },
        // The time service's file, which every image carries (decision
        // 0207).
        Written {
            path: atomos_time_interface::CONFIGURATION,
            field: "time",
            party: Party::Atomos,
            place: None,
        },
    ];
    out.extend(
        config.description.as_ref().map(|description| {
            person("/etc/machine-info", "description", known(Some(description)))
        }),
    );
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
    Ok(Judged {
        openings,
        claims,
        findings,
    })
}

/// The file's claims and every conflict among them, judged once: each
/// claim as the build's record keeps it, and each finding with its holders
/// said as their sides ([`Holder::side`]) -- none of either where a path
/// of the file names no object, which `validate` refuses on its own.
pub(crate) fn conflicts(config: &Config) -> (Vec<RecordedClaim>, Vec<Conflict>) {
    judged("", config).map_or_default(|judged| {
        let side = |holder: &Holder<'_>, party, object: Option<&Object>| {
            holder.side(config, &judged.openings, (party, object))
        };
        let claims = judged
            .claims
            .iter()
            .map(|claimed| RecordedClaim {
                holder: side(&claimed.holder, claimed.party, Some(claimed.claim.object())).said(),
                party: claimed.party.word(),
                object: claimed.claim.object().to_string(),
                exclusive: matches!(claimed.claim, Claim::Exclusive(_)),
                liveness: claimed.liveness.word(),
            })
            .collect();
        let conflicts = judged
            .findings
            .iter()
            .map(|finding| Conflict::of(finding, side))
            .collect();
        (claims, conflicts)
    })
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

/// Whether `opening` is the one whose port is `object`: its socket, bound
/// on every address of both families, as its program's claim names it
/// ([`ports`]).
fn answers_on(opening: &Opening, object: &Object) -> bool {
    Port {
        protocol: opening.protocol(),
        number: opening.port(),
    }
    .socket()
    .is_some_and(|socket| *object == Object::Listen(socket))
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
                    whose_port(config, opening.of()),
                    Port {
                        protocol: opening.protocol(),
                        number: opening.port(),
                    },
                )
            }),
    );
    claims
}

/// Whose the port of atomos's program behind an opening is: the person's
/// where the project file writes it -- a link's `port:` -- so that a clash
/// is theirs to part, with the way out; atomos's where atomos chose it, a
/// link's led to by its name among them ([`crate::project::Link::led`]).
fn whose_port(config: &Config, of: &Of) -> Party {
    match of {
        Of::Link(name)
            if config
                .links
                .iter()
                .any(|link| link.name == *name && link.port_at.is_some()) =>
        {
            Party::Person
        }
        _ => Party::Atomos,
    }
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

    /// A gateway at the end of the links `ber-ham` and `ber-muc`, both on
    /// udp/64505, the second's `port:` written where `written`: told as
    /// the project tells a machine its links, past the project's own check,
    /// which refuses two links of one machine on one port before.
    fn two_links_on_one_port(written: bool) -> crate::schema::Config {
        use crate::error::Location;
        use crate::project::{Carried, LinkEnd, LinkPeer};
        let mut config = crate::recommended::on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 10.0.0.0/24\n    vlan: 10\n  \
             - name: uplink\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - \
             network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let at = |line| Location { line, column: 11 };
        config.links = [("ber-ham", 0_u64), ("ber-muc", 1)]
            .into_iter()
            .map(|(name, index)| LinkEnd {
                name: name.to_owned(),
                entered: at(31 + 3 * index),
                entry: format!("wireguard_{name}_gw"),
                address: "10.0.0.1/32".to_owned(),
                port: 64_505,
                port_at: (written && index == 1).then(|| at(33 + 3 * index)),
                sends: vec!["lan".to_owned()],
                named: at(34 + 3 * index),
                keepalive: false,
                peer: LinkPeer {
                    name: format!("gw-{index}"),
                    named: at(32 + 3 * index),
                    address: format!("10.1.{index}.1"),
                    endpoint: None,
                    carries: vec![Carried {
                        network: format!("lan-{index}"),
                        range: format!("10.1.{index}.0/24"),
                    }],
                    key: None,
                },
            })
            .collect();
        config
    }

    /// Verifies: REQ-RESOURCE-49, REQ-NET-844. Technique: partition -- two
    /// links of one machine on one port, both ports atomos's, and one the
    /// person's. Oracle: specification (the coordinator's ruling on the
    /// review of block conflictalgebra, finding 7: two of atomos's own
    /// programs on one port are atomos's defect, with no way out; the
    /// brief of block tunnelports, item 3: a port the person writes is the
    /// person's conflict, with the way out) -- the first said as atomos's
    /// defect, the second as the person's, at the written `port:`.
    #[test]
    fn two_links_on_one_port_are_atomos_s_defect_unless_the_person_wrote_one() {
        use crate::error::Error;
        let led = two_links_on_one_port(false);
        let Err(Error::Contradiction(defect)) = super::super::validate("gw.atomos.yaml", &led)
        else {
            panic!("two links atomos put on one port are not refused");
        };
        assert!(
            defect.problem.ends_with(
                "both answer on udp/64505: two of atomos's own programs on one port, a defect \
                 of atomos"
            ),
            "{defect}"
        );
        assert!(defect.remedy.contains("atomos is to mend that"), "{defect}");
        let written = two_links_on_one_port(true);
        let Err(Error::Contradiction(theirs)) = super::super::validate("gw.atomos.yaml", &written)
        else {
            panic!("a link written on another's port is not refused");
        };
        assert!(
            theirs
                .problem
                .starts_with("the link ber-muc answers on udp/64505, which WireGuard link ber-ham"),
            "{theirs}"
        );
        assert_eq!(
            (theirs.primary.field.as_str(), theirs.primary.location.line),
            ("links.port", 36),
            "{theirs}"
        );
        assert!(
            theirs
                .remedy
                .starts_with("write another `port:` on the link ber-muc in the project file")
                && !theirs.remedy.contains("atomos is to mend"),
            "{theirs}"
        );
    }
}
