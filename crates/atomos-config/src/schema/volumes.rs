// SPDX-License-Identifier: Apache-2.0

//! A volume, written in the project as an entry of its own (roadmap M5.87;
//! research `platform-services.md` §4.3, §5.12; decision 0127): a dataset of
//! a machine's pool that a workload mounts.
//!
//! ```yaml
//! volumes:
//!   - name: search-index
//!     machines: [srv3]
//!     backed_up: false   # rebuilt from the shop's database
//! ```
//!
//! Durable state belongs in the platform services, and a local volume is a
//! weakening of its own for an application that cannot cluster (the owner,
//! 2026-12-18 ~18:05): a workload that mounts one runs once, on the machines
//! the volume names, and says so ([`crate::warnings::LOCAL_STATE`]). What
//! more than one machine means -- where copies live -- is roadmap M5.116's.
//! Its size, `size` in the study (§4.3), is not read yet, as a bucket's is
//! not ([`super::buckets`]).

use atomos_brake::kept::NAME;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::units::named;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// One volume.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    /// Described in [`Self::BLOCK`] as `name`.
    pub name: Spanned<String>,
    /// Described in [`Self::BLOCK`] as `machines`.
    ///
    /// In no order; where one machine may hold workloads' data, a
    /// consequence ([`crate::workload::placement`]). A machine that
    /// provides a network is refused in it (F11).
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// Described in [`Self::BLOCK`] as `backed_up`.
    #[serde(default)]
    pub backed_up: Option<Spanned<bool>>,
}

impl Described for Volume {
    const BLOCK: &'static Block = {
        let (name, machines, backed_up) = match None::<&Self> {
            Some(Self {
                name,
                machines,
                backed_up,
            }) => (Some(name), Some(machines), Some(backed_up)),
            None => (None, None, None),
        };
        &Block {
            name: "Volume",
            help: "A dataset of a machine's pool that a workload mounts as a directory.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused(
                        "the volume's name, which a workload's `mounts` names; one namespace with \
                            the databases, key-value stores and buckets",
                    ),
                    "Its name, by which a workload mounts it, and which no other database, \
                        key-value store, bucket or volume of the project has.",
                )
                .naming("a volume's name"),
                Field::of(
                    machines,
                    "machines",
                    Kind::Choice,
                    Absence::Unwritten(
                        "choice-not-written: where several single machines that provide no \
                            network may hold workloads' data, the ones whose pools hold it, \
                            recommended where its workload's other local entries are; refused \
                            written where one may, and naming a machine that provides a network",
                    ),
                    "The machines whose pools hold it, where several machines may hold the \
                        workloads' data.",
                )
                .naming("machine names"),
                Field::of(
                    backed_up,
                    "backed_up",
                    Kind::Standard,
                    Absence::Standard(
                        "backed up, the standard; written only `false` -- the warning \
                            `not-backed-up`; `true`, the standard written, is refused",
                    ),
                    "Whether it is backed up: `false` only for content that can be fetched or \
                        rebuilt, which the build warns of.",
                ),
            ],
        }
    };
}

/// Each volume on its own terms: its name.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(path: &str, volumes: &[Volume]) -> Result<(), Error> {
    for volume in volumes {
        named(
            path,
            "volumes.name",
            &volume.name,
            NAME,
            "names the volume, and the dataset that holds it",
        )?;
    }
    Ok(())
}
