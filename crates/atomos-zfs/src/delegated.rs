// SPDX-License-Identifier: Apache-2.0

//! ZFS's delegation (`zfs_set_fsacl()`, `zfs_get_fsacl()`, `<libzfs.h>`,
//! OpenZFS 2.4.5): a grant of the permissions atomos delegates
//! ([`atomos_zfs_model::delegation`]) set on a dataset, or taken away from
//! it, read back and held to what was meant.

use atomos_zfs_model::delegation::{self, Grant, Granted};
use atomos_zfs_model::names::Dataset;
use atomos_zfs_model::nvlist;

use crate::{Error, Zfs, list};

impl Zfs {
    /// `grant` added to the delegation of `dataset`, then read back: done
    /// only where ZFS holds for the grant's user and scope exactly its
    /// permissions (`zfs_set_fsacl()`, `zfs_get_fsacl()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Granted`] where what ZFS holds after is not the grant --
    /// a permission more or less for the user, granted before by another;
    /// [`Error::Library`]; an answer that cannot be read.
    #[doc(alias = "zfs_set_fsacl")]
    #[doc(alias = "zfs_get_fsacl")]
    pub fn allow(&self, dataset: &Dataset, grant: &Grant) -> Result<(), Error> {
        let opened = self.dataset(dataset.as_str())?;
        let code = opened.handle().allow(&list(&grant.list())?);
        self.refused_unless(code, format!("granting permissions on {dataset}"))?;
        let granted = self.granted(dataset)?;
        let own: Vec<Granted> = granted
            .into_iter()
            .filter(|entry| entry.on == dataset.as_str())
            .collect();
        let unlike = Error::Granted {
            dataset: dataset.to_string(),
            permissions: grant.permissions().to_string(),
        };
        grant.is_held_by(&own).then_some(()).ok_or(unlike)
    }

    /// `grant` taken away from the delegation of `dataset`, then read back:
    /// done only where ZFS holds for the grant's user, in the places it
    /// names, none of its permissions any more (`zfs_set_fsacl()`,
    /// `zfs_get_fsacl()`, `<libzfs.h>`). What the user holds on the
    /// datasets below, granted on them, is theirs.
    ///
    /// # Errors
    ///
    /// [`Error::Ungranted`] where ZFS still holds a permission of it for
    /// the user on the dataset; [`Error::Library`]; an answer that cannot
    /// be read.
    #[doc(alias = "zfs_set_fsacl")]
    #[doc(alias = "zfs_get_fsacl")]
    pub fn unallow(&self, dataset: &Dataset, grant: &Grant) -> Result<(), Error> {
        let opened = self.dataset(dataset.as_str())?;
        let code = opened.handle().unallow(&list(&grant.list())?);
        self.refused_unless(code, format!("taking permissions away on {dataset}"))?;
        let granted = self.granted(dataset)?;
        let own: Vec<Granted> = granted
            .into_iter()
            .filter(|entry| entry.on == dataset.as_str())
            .collect();
        let held = Error::Ungranted {
            dataset: dataset.to_string(),
            permissions: grant.permissions().to_string(),
        };
        grant.is_gone_from(&own).then_some(()).ok_or(held)
    }

    /// The grants of `dataset` and of the datasets above it that hold any
    /// (`zfs_get_fsacl()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; an answer that cannot be read.
    #[doc(alias = "zfs_get_fsacl")]
    pub fn granted(&self, dataset: &Dataset) -> Result<Vec<Granted>, Error> {
        let opened = self.dataset(dataset.as_str())?;
        let doing = format!("reading the permissions of {dataset}");
        let answered = opened.handle().granted();
        let packed = answered.map_err(|_| self.refused(doing))?;
        Ok(delegation::read(&nvlist::read(&packed)?)?)
    }
}
