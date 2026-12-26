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

/// One volume.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    /// Its name, unique among the entries that keep data: the project's
    /// databases, key-value stores, buckets and volumes.
    pub name: Spanned<String>,
    /// The machines whose pools hold it, in no order: a choice where
    /// several machines hold workloads' data, a consequence elsewhere
    /// ([`crate::workload::placement`]).
    #[serde(default)]
    pub machines: Option<Spanned<Vec<Spanned<String>>>>,
    /// Whether it is backed up: absent, the standard; written `false`, for
    /// content that is fetched or rebuilt, a deviation acknowledged.
    #[serde(default)]
    pub backed_up: Option<Spanned<bool>>,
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
