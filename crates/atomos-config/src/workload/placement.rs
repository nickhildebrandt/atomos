// SPDX-License-Identifier: Apache-2.0

//! Where data lives (research `platform-services.md` §4.3, "the rule for
//! placement, stated once"; decision 0127).
//!
//! *Where data lives on a disk is written wherever it is a choice*: on a
//! database cluster, a key-value store that does not evict and a volume,
//! wherever several machines may hold a workload's data. With one machine
//! it is a consequence, and written it is refused. One word says it on every
//! entry, `machines`, a set in no order: which of a cluster's instances is
//! the primary changes with every failover. A store that evicts holds
//! nothing and is spread by the scheduler, as is a workload without local
//! data -- atomos's standard, since holding nothing its best place does not
//! depend on purpose -- and a bucket lives on atomos's own object storage,
//! whose servers place it (roadmap M23).
//!
//! **A workload's local entries share one placement**: the per-service
//! restore cuts a workload's state with one snapshot of one pool, so a
//! workload whose volumes and stores stand apart is refused, naming each
//! line. Its database cluster is cut by its own restore point and may stand
//! elsewhere. The workload itself runs where a volume it mounts is, and is
//! spread by the scheduler otherwise: a store is reached over the network.

use std::collections::BTreeSet;
use std::fmt;

use atomos_yaml::Spanned;

use super::{Context, Platform, anchor, as_set, contradiction, invalid};
use crate::error::{Error, Location};
use crate::schema::at;
use crate::schema::database_clusters::DatabaseCluster;
use crate::schema::key_value_stores::KeyValueStore;
use crate::schema::volumes::Volume;
use crate::schema::workloads::Workload;

/// Where a workload or an entry stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placement {
    /// On the machines its `machines` names, written at that line.
    Written {
        /// The machines, in no order.
        machines: BTreeSet<String>,
        /// Where `machines` is written.
        at: Location,
    },
    /// On the one machine that may hold a workload's data: a consequence of
    /// the project's machines, at that machine's entry.
    Alone {
        /// The machine, as a set of one.
        machines: BTreeSet<String>,
        /// Its entry's name in the project file.
        at: Location,
    },
    /// A workload's that mounts a volume: where the volume is.
    With {
        /// The volume whose placement it follows: the first it mounts.
        entry: String,
        /// Its machines.
        machines: BTreeSet<String>,
        /// Where the workload mounts it.
        at: Location,
    },
    /// Spread by the scheduler across the machines that may run it: what
    /// holds nothing on a machine of its own.
    Spread,
    /// On the plane's machine, the project's `plane`, at its line: where
    /// the plane's own workloads and entries stand, a consequence of the
    /// plane (§3.3).
    Plane {
        /// The plane's machine, as a set of one.
        machines: BTreeSet<String>,
        /// The project's `plane`.
        at: Location,
    },
    /// On atomos's own object storage, whose servers place it.
    ObjectStorage,
    /// A choice not written where it applies: [`super::choices`] refuses it.
    Unwritten,
}

impl Placement {
    /// The machines it stands on, where those are known.
    #[must_use]
    pub fn machines(&self) -> Option<&BTreeSet<String>> {
        match self {
            Self::Written { machines, .. }
            | Self::Alone { machines, .. }
            | Self::With { machines, .. }
            | Self::Plane { machines, .. } => Some(machines),
            Self::Spread | Self::ObjectStorage | Self::Unwritten => None,
        }
    }

    /// The line it follows from, where one does.
    #[must_use]
    pub fn from(&self) -> Option<Location> {
        match self {
            Self::Written { at, .. }
            | Self::Alone { at, .. }
            | Self::With { at, .. }
            | Self::Plane { at, .. } => Some(*at),
            Self::Spread | Self::ObjectStorage | Self::Unwritten => None,
        }
    }

    /// The field it follows from, as the files write it, where one does:
    /// the entry's `machines`, the one machine's entry, the volume a
    /// workload mounts, or the project's `plane`.
    #[must_use]
    pub const fn field(&self) -> Option<&'static str> {
        match self {
            Self::Written { .. } => Some("machines"),
            Self::Alone { .. } => Some("machines.name"),
            Self::With { .. } => Some("workloads.mounts.volume"),
            Self::Plane { .. } => Some("plane"),
            Self::Spread | Self::ObjectStorage | Self::Unwritten => None,
        }
    }
}

impl Placement {
    /// Where it stands for a declarer of `trust`: on the one machine that
    /// may hold it, for the plane's, which is the plane's machine.
    #[must_use]
    pub fn of(self, trust: super::Trust) -> Self {
        match (self, trust) {
            (Self::Alone { machines, at }, super::Trust::Plane) => Self::Plane { machines, at },
            (placement, _) => placement,
        }
    }
}

impl fmt::Display for Placement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let joined = |machines: &BTreeSet<String>| {
            machines
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match self {
            Self::Written { machines, .. } => write!(formatter, "on {}", joined(machines)),
            Self::Alone { machines, .. } => write!(
                formatter,
                "on {}, the one machine that holds workloads' data",
                joined(machines)
            ),
            Self::With {
                entry, machines, ..
            } => {
                write!(formatter, "on {}, with {entry}", joined(machines))
            }
            Self::Plane { machines, .. } => {
                write!(formatter, "on {}, the plane's machine", joined(machines))
            }
            Self::Spread => formatter.write_str("spread by the scheduler"),
            Self::ObjectStorage => formatter.write_str("across the object storage's servers"),
            Self::Unwritten => formatter.write_str("not written"),
        }
    }
}

/// How many machines a kind of entry stands on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bound {
    /// One or more: a cluster's instances, a volume's copies (roadmap
    /// M5.116).
    AtLeastOne,
    /// Exactly one: a store that does not evict, whose append-only file
    /// one machine's pool holds.
    ExactlyOne,
}

/// Where `cluster`, written in `file`, stands.
///
/// # Errors
///
/// As [`placed`].
pub fn of_cluster(
    context: &Context<'_>,
    file: &str,
    cluster: &DatabaseCluster,
) -> Result<Placement, Error> {
    placed(
        context,
        file,
        ("database_clusters.machines", cluster.machines.as_ref()),
        &cluster.name,
        Bound::AtLeastOne,
    )
}

/// Where `volume`, written in `file`, stands.
///
/// # Errors
///
/// As [`placed`].
pub fn of_volume(context: &Context<'_>, file: &str, volume: &Volume) -> Result<Placement, Error> {
    placed(
        context,
        file,
        ("volumes.machines", volume.machines.as_ref()),
        &volume.name,
        Bound::AtLeastOne,
    )
}

/// Where `store`, written in `file`, stands: spread where it evicts, and
/// then neither placed nor backed up by a line.
///
/// # Errors
///
/// [`Error::Invalid`] at `machines` or `backed_up` written on a store that
/// evicts, at `backed_up: true`; as [`placed`] for one that does not evict.
pub fn of_store(
    context: &Context<'_>,
    file: &str,
    store: &KeyValueStore,
) -> Result<Placement, Error> {
    if !store.evicting.value {
        if let Some(backed_up) = store.backed_up.as_ref().filter(|written| written.value) {
            return Err(invalid(
                file,
                at(backed_up),
                "key_value_stores.backed_up",
                (
                    "the standard written",
                    "nothing, or `false` to depart from it",
                ),
                "true".to_owned(),
                "take it out: what a store that does not evict persists is backed up as the \
                 standard, and the standard written states nothing (rules.md, D6)",
            ));
        }
        return placed(
            context,
            file,
            ("key_value_stores.machines", store.machines.as_ref()),
            &store.name,
            Bound::ExactlyOne,
        );
    }
    let evicts = |location, field: &str, what: &str| {
        Err(contradiction(
            file,
            format!("{:?} evicts, and {what}", store.name.value),
            (
                location,
                field,
                "a consequence written: a store that evicts keeps nothing",
            ),
            vec![anchor(
                at(&store.evicting),
                "key_value_stores.evicting",
                "the least recently used key goes when it is full",
            )],
            "take it out: a store that evicts persists nothing, so it is spread by the \
             scheduler and never backed up",
        ))
    };
    if let Some(machines) = &store.machines {
        return evicts(
            at(machines),
            "key_value_stores.machines",
            "its `machines` places what it does not keep",
        );
    }
    if let Some(backed_up) = &store.backed_up {
        return evicts(
            at(backed_up),
            "key_value_stores.backed_up",
            "its `backed_up` speaks of a backup of what it does not keep",
        );
    }
    Ok(Placement::Spread)
}

/// Where an entry stands, of its `machines` as `file` writes it at `field`:
/// written where several machines may hold workloads' data, on the one
/// machine that may where there is one.
///
/// # Errors
///
/// [`Error::Invalid`] at `machines` written where it is a consequence,
/// written empty, naming a machine that holds no workload's data or one
/// twice, or naming more than `bound` allows; at the entry's name where no
/// machine of the project may hold its data.
pub fn placed(
    context: &Context<'_>,
    file: &str,
    (field, written): (&str, Option<&Spanned<Vec<Spanned<String>>>>),
    name: &Spanned<String>,
    bound: Bound,
) -> Result<Placement, Error> {
    let holders = || {
        context
            .holders
            .iter()
            .map(|machine| machine.name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let Some(machines) = written else {
        return match context.holders.as_slice() {
            [] => Err(no_holder(
                file,
                at(name),
                field,
                format!("{:?}, and no single machine", name.value),
            )),
            [alone] => Ok(Placement::Alone {
                machines: BTreeSet::from([alone.name.to_owned()]),
                at: alone.at,
            }),
            _ => Ok(Placement::Unwritten),
        };
    };
    if context.holders.is_empty() {
        return Err(no_holder(
            file,
            at(machines),
            field,
            format!("{:?}, and no single machine", as_set(&machines.value)),
        ));
    }
    if !context.placement_is_a_choice() {
        return Err(invalid(
            file,
            at(machines),
            field,
            (
                "a consequence written: where data lives with one machine to hold it",
                "no such line: it follows",
            ),
            format!("{:?}", super::as_set(&machines.value)),
            &format!(
                "take it out: {} is the one machine of the project that holds workloads' \
                 data, and a line that follows from the files is not written (decision 0100)",
                holders()
            ),
        ));
    }
    if machines.value.is_empty() {
        return Err(invalid(
            file,
            at(machines),
            field,
            ("an empty placement", "the machines, one at least"),
            "[]".to_owned(),
            "name the machines whose pools hold it; a list written empty is refused (D1)",
        ));
    }
    crate::schema::once(file, &machines.value, field, "machine")?;
    each_a_holder(context, file, field, &machines.value)?;
    if bound == Bound::ExactlyOne && machines.value.len() > 1 {
        return Err(invalid(
            file,
            at(machines),
            field,
            (
                "a store that does not evict on more than one machine",
                "exactly one machine",
            ),
            format!("{:?}", as_set(&machines.value)),
            "name the one machine whose pool holds its append-only file; a store's replicas \
             follow from what the workloads that use it need (roadmap M5.101)",
        ));
    }
    Ok(Placement::Written {
        machines: as_set(&machines.value),
        at: at(machines),
    })
}

/// Each of `machines`, written at `field` of `file`, one that may hold a
/// workload's data.
///
/// # Errors
///
/// [`Error::Invalid`] at the first that provides a network (F11) or holds
/// none.
fn each_a_holder(
    context: &Context<'_>,
    file: &str,
    field: &str,
    machines: &[Spanned<String>],
) -> Result<(), Error> {
    let holders = || {
        context
            .holders
            .iter()
            .map(|machine| machine.name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    for machine in machines {
        if context.providers.contains(&machine.value.as_str()) {
            return Err(invalid(
                file,
                at(machine),
                field,
                (
                    "a machine that provides a network",
                    "a single machine of the project that provides none",
                ),
                format!("{:?}; those that may are {}", machine.value, holders()),
                "name a machine that provides no network: a router never depends on the \
                 cluster (F11), so it holds no workload's data",
            ));
        }
        if !context
            .holders
            .iter()
            .any(|holder| holder.name == machine.value)
        {
            return Err(invalid(
                file,
                at(machine),
                field,
                (
                    "no machine that holds workloads' data",
                    "a single machine of the project",
                ),
                format!("{:?}; those that may are {}", machine.value, holders()),
                "name a single machine of the project's `machines`: a class's machines have no \
                 identity to place data on, and a router pair runs no workload",
            ));
        }
    }
    Ok(())
}

/// The refusal of data in a project no single machine of which may hold
/// it, at `location`.
fn no_holder(file: &str, location: Location, field: &str, found: String) -> Error {
    invalid(
        file,
        location,
        field,
        (
            "data no machine of the project may hold",
            "a single machine of the project",
        ),
        found,
        "a workload's data is held on a single machine's pool: a class's machines have no \
         identity to place it on, and a router pair runs no workload",
    )
}

/// Where `workload`, written in `file`, runs, its local entries -- the
/// volumes it mounts and the stores it uses that do not evict -- held to one
/// placement: with the first volume it mounts, where it mounts one, as a
/// volume is mounted where it is; else spread by the scheduler, as a store
/// is reached over the network wherever it stands (research
/// `platform-services.md` §4.2: a workload whose stores stand on one machine
/// runs its copies spread).
///
/// # Errors
///
/// [`Error::Contradiction`] naming the reference and the placement of each
/// local entry, where two stand apart.
pub fn of_workload(
    platform: &Platform<'_>,
    file: &str,
    workload: &Workload,
) -> Result<Placement, Error> {
    /// One local entry: the workload's reference, its field, the entry's
    /// placement and the field that writes it.
    type Local<'p> = (
        &'p Spanned<String>,
        &'static str,
        &'p Placement,
        &'static str,
    );
    let volumes = workload.volumes().filter_map(|name| {
        let volume = platform.volume(&name.value)?;
        Some((
            name,
            "workloads.mounts.volume",
            &volume.placement,
            "volumes.machines",
        ))
    });
    let stores = workload.key_value_stores.iter().filter_map(|name| {
        let store = platform.key_value_store(&name.value)?;
        (!store.declared.evicting.value).then_some((
            name,
            "workloads.key_value_stores",
            &store.placement,
            "key_value_stores.machines",
        ))
    });
    let local: Vec<(Local<'_>, &BTreeSet<String>)> = volumes
        .chain(stores)
        .filter_map(|entry: Local<'_>| entry.2.machines().map(|machines| (entry, machines)))
        .collect();
    let Some(((first, first_field, first_placement, first_written), machines)) = local.first()
    else {
        return Ok(Placement::Spread);
    };
    if let Some(((other, other_field, other_placement, other_written), _)) =
        local.iter().find(|(_, others)| others != machines)
    {
        let placed_at = |name: &Spanned<String>, placement: &Placement, field: &str| {
            anchor(
                placement.from().unwrap_or(at(name)),
                field,
                &format!("{} is {placement}", name.value),
            )
        };
        return Err(contradiction(
            file,
            format!(
                "{:?} keeps its data apart: {:?} and {:?} stand on different machines",
                workload.name.value, first.value, other.value
            ),
            (
                at(other),
                other_field,
                "a local entry of the workload, apart from the first",
            ),
            vec![
                anchor(at(first), first_field, "the workload's first local entry"),
                placed_at(first, first_placement, first_written),
                placed_at(other, other_placement, other_written),
            ],
            "place every volume and every store that does not evict of one workload on the same \
             machines: its state is restored as one snapshot of one pool (per-service restore \
             §4.3), and its database cluster may stand elsewhere. A store that does not evict \
             stands on one machine, so a workload that uses one mounts volumes of that machine \
             alone; what a volume on several machines holds is roadmap M5.116's",
        ));
    }
    let mounted = local
        .iter()
        .find(|((_, field, _, _), _)| *field == "workloads.mounts.volume");
    Ok(match mounted {
        Some(((volume, _, _, _), machines)) => Placement::With {
            entry: volume.value.clone(),
            machines: (*machines).clone(),
            at: at(volume),
        },
        None => Placement::Spread,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::Placement;
    use crate::error::Location;

    /// Verifies: REQ-CONFIG-735. Technique: partition. Oracle: specification.
    ///
    /// Each placement names the field it follows from, as the files write
    /// it, and those that follow from none name none.
    #[test]
    fn each_placement_names_the_field_it_follows_from() {
        let machines = BTreeSet::from(["s1".to_owned()]);
        let at = Location { line: 1, column: 1 };
        let placements = [
            (
                Placement::Written {
                    machines: machines.clone(),
                    at,
                },
                Some("machines"),
            ),
            (
                Placement::Alone {
                    machines: machines.clone(),
                    at,
                },
                Some("machines.name"),
            ),
            (
                Placement::With {
                    entry: "data".to_owned(),
                    machines: machines.clone(),
                    at,
                },
                Some("workloads.mounts.volume"),
            ),
            (Placement::Plane { machines, at }, Some("plane")),
            (Placement::Spread, None),
            (Placement::ObjectStorage, None),
            (Placement::Unwritten, None),
        ];
        for (placement, field) in placements {
            assert_eq!(placement.field(), field, "{placement:?}");
        }
    }
}
