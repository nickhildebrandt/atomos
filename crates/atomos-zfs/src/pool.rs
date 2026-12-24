// SPDX-License-Identifier: Apache-2.0

//! An imported pool (`zpool_handle_t`, `<libzfs.h>`, OpenZFS 2.4.5): its
//! state, read once from the configuration libzfs answers; why it is as it
//! is; its size; its scrub and the trim of the disks ZFS can write to,
//! each waited for; its history.

use atomos_zfs_model::history::{self, Record};
use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::state::{self, Device, PoolState};

use crate::raw::{self, ffi};
use crate::{Error, Zfs, codes, list};

/// A pool, imported and open.
#[derive(Debug)]
pub struct Pool<'a> {
    /// The libraries it was opened by.
    zfs: &'a Zfs,
    /// Its handle.
    handle: raw::PoolHandle<'a>,
    /// Its name.
    name: String,
}

/// Why a pool is as it is (`zpool_status_t`, `<libzfs.h>`): its status
/// and the message ID of ZFS's knowledge base that explains it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The status, by its number.
    code: ffi::zpool_status_t,
    /// The message ID, `ZFS-8000-2Q`, where the status has one.
    message: Option<String>,
}

impl Status {
    /// Its name, `ZPOOL_STATUS_MISSING_DEV_R`; none for a number 2.4.5
    /// does not have.
    #[must_use]
    pub fn word(&self) -> Option<&'static str> {
        crate::error::named(&codes::STATUS, self.code)
    }

    /// The message ID of ZFS's knowledge base that explains it,
    /// `ZFS-8000-2Q`, where the status has one.
    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    /// Whether the pool is healthy, as `zpool status -x` counts one: its
    /// status `ZPOOL_STATUS_OK`, or one that only says a feature or a
    /// version it could have -- `ZPOOL_STATUS_VERSION_OLDER`,
    /// `ZPOOL_STATUS_FEAT_DISABLED`, `ZPOOL_STATUS_COMPATIBILITY_ERR`,
    /// `ZPOOL_STATUS_INCOMPATIBLE_FEAT` (`zpool_main.c`, OpenZFS 2.4.5).
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        HEALTHY.contains(&self.code)
    }
}

/// The statuses `zpool status -x` says a pool healthy of.
const HEALTHY: [ffi::zpool_status_t; 5] = [
    ffi::ZPOOL_STATUS_OK,
    ffi::ZPOOL_STATUS_VERSION_OLDER,
    ffi::ZPOOL_STATUS_FEAT_DISABLED,
    ffi::ZPOOL_STATUS_COMPATIBILITY_ERR,
    ffi::ZPOOL_STATUS_INCOMPATIBLE_FEAT,
];

/// What a trim did, of each leaf of the pool's state
/// ([`PoolState::leaves`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Trimmed {
    /// The leaves trimmed, by their paths -- or found trimming already --
    /// each trim waited for.
    pub trimmed: Vec<String>,
    /// The leaves that take no discard (`EZFS_TRIM_NOTSUP`): nothing to
    /// do, and no failure.
    pub unsupported: Vec<String>,
    /// The leaves ZFS cannot write to, left to the health check.
    pub left: Vec<Device>,
}

impl<'a> Pool<'a> {
    /// The pool `name`, open as `handle`.
    pub(crate) fn new(zfs: &'a Zfs, handle: raw::PoolHandle<'a>, name: &str) -> Self {
        Self {
            zfs,
            handle,
            name: name.to_owned(),
        }
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Its state as it is now (`zpool_refresh_stats()`,
    /// `zpool_get_config()`, `<libzfs.h>`): its health and each device's,
    /// the scan that runs or ran, the data lost, its room.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; a configuration that cannot be read.
    #[doc(alias = "zpool_get_config")]
    #[doc(alias = "zpool_refresh_stats")]
    pub fn state(&self) -> Result<PoolState, Error> {
        let packed = self.handle.config().map_err(|_| {
            self.zfs
                .refused(format!("reading the pool {}'s state", self.name))
        })?;
        Ok(state::read(&nvlist::read(&packed)?)?)
    }

    /// Why it is as it is (`zpool_get_status()`, `<libzfs.h>`).
    #[doc(alias = "zpool_get_status")]
    #[must_use]
    pub fn status(&self) -> Status {
        let (code, message) = self.handle.status();
        Status { code, message }
    }

    /// How large it is, in bytes (`zpool_get_prop_int()` of
    /// `ZPOOL_PROP_SIZE`, `<libzfs.h>`); none where it cannot be read,
    /// which the library answers as 0 -- a size no pool has.
    #[doc(alias = "zpool_get_prop_int")]
    #[must_use]
    pub fn size(&self) -> Option<u64> {
        Some(self.handle.property(ffi::ZPOOL_PROP_SIZE)).filter(|size| *size > 0)
    }

    /// It scrubbed, and the scrub waited for (`zpool_scan()` of
    /// `POOL_SCAN_SCRUB`, then `zpool_wait()` of `ZPOOL_WAIT_SCRUB`,
    /// `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`].
    #[doc(alias = "zpool_scan")]
    #[doc(alias = "zpool_wait")]
    pub fn scrub(&self) -> Result<(), Error> {
        if self
            .handle
            .scan(ffi::POOL_SCAN_SCRUB, ffi::POOL_SCRUB_NORMAL)
            != 0
        {
            return Err(self
                .zfs
                .refused(format!("scrubbing the pool {}", self.name)));
        }
        match self.handle.wait(ffi::ZPOOL_WAIT_SCRUB) {
            0 => Ok(()),
            _ => Err(self
                .zfs
                .refused(format!("waiting for the pool {}'s scrub", self.name))),
        }
    }

    /// The leaves of it ZFS can write to trimmed, one by one, and every
    /// trim waited for (`zpool_trim()` of `POOL_TRIM_START` for each, then
    /// `zpool_wait()` of `ZPOOL_WAIT_TRIM`, `<libzfs.h>`): OpenZFS refuses
    /// the whole trim for one leaf it cannot write to, and says which leaf
    /// takes no discard only of one named alone. A leaf trimming already is
    /// waited for as well.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] but for a leaf that takes no discard; its
    /// state's errors; a list that cannot be handed over.
    #[doc(alias = "zpool_trim")]
    #[doc(alias = "zpool_wait")]
    pub fn trim(&self) -> Result<Trimmed, Error> {
        let state = self.state()?;
        let (writable, left) = state.leaves();
        let mut done = Trimmed {
            left: left.into_iter().cloned().collect(),
            ..Trimmed::default()
        };
        for path in writable {
            let one = list(&NvList::new().with(path, Value::Boolean))?;
            if self.handle.trim(&one) == 0 {
                done.trimmed.push(path.to_owned());
                continue;
            }
            match self
                .zfs
                .refused(format!("trimming {path} of the pool {}", self.name))
            {
                Error::Library { code, .. } if code.0 == ffi::EZFS_TRIM_NOTSUP => {
                    done.unsupported.push(path.to_owned());
                }
                Error::Library { code, .. } if code.0 == ffi::EZFS_TRIMMING => {
                    done.trimmed.push(path.to_owned());
                }
                error => return Err(error),
            }
        }
        if !done.trimmed.is_empty() && self.handle.wait(ffi::ZPOOL_WAIT_TRIM) != 0 {
            return Err(self
                .zfs
                .refused(format!("waiting for the pool {}'s trim", self.name)));
        }
        Ok(done)
    }

    /// It let go: exported, never forced (`zpool_export()`, `<libzfs.h>`),
    /// so that the next import finds it as nobody's -- what a pool created
    /// whose GUID could not be kept is (Q-370).
    ///
    /// # Errors
    ///
    /// [`Error::Library`], with libzfs's reason: a dataset of it busy.
    #[doc(alias = "zpool_export")]
    pub fn export(self) -> Result<(), Error> {
        match self.handle.export() {
            0 => Ok(()),
            _ => Err(self
                .zfs
                .refused(format!("letting go of the pool {}", self.name))),
        }
    }

    /// Its history, every record (`zpool_get_history()`, `<libzfs.h>`),
    /// read on until it ends.
    ///
    /// # Errors
    ///
    /// [`Error::Library`]; a record that cannot be read.
    #[doc(alias = "zpool_get_history")]
    pub fn history(&self) -> Result<Vec<Record>, Error> {
        let mut records = Vec::new();
        let mut offset = 0;
        loop {
            let (packed, next, ended) = self.handle.history(offset).map_err(|_| {
                self.zfs
                    .refused(format!("reading the pool {}'s history", self.name))
            })?;
            records.extend(history::records(&nvlist::read(&packed)?));
            if ended || next == offset {
                return Ok(records);
            }
            offset = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Status;
    use crate::raw::ffi;

    /// Verifies: REQ-ZFS-6, REQ-ZFS-11. Technique: equivalence
    /// partitioning of a status. Oracle: the generated binding, and
    /// `zpool status -x`'s healthy statuses (`zpool_main.c`, OpenZFS
    /// 2.4.5).
    #[test]
    fn a_status_is_said_by_its_name_and_healthy_as_zpool_status_x_counts() {
        let ok = Status {
            code: ffi::ZPOOL_STATUS_OK,
            message: None,
        };
        assert!(ok.is_healthy());
        assert_eq!(ok.word(), Some("ZPOOL_STATUS_OK"));
        for code in [
            ffi::ZPOOL_STATUS_VERSION_OLDER,
            ffi::ZPOOL_STATUS_FEAT_DISABLED,
            ffi::ZPOOL_STATUS_COMPATIBILITY_ERR,
            ffi::ZPOOL_STATUS_INCOMPATIBLE_FEAT,
        ] {
            let status = Status {
                code,
                message: Some("ZFS-8000-EY".to_owned()),
            };
            assert!(status.is_healthy(), "{:?}", status.word());
        }
        let missing = Status {
            code: ffi::ZPOOL_STATUS_MISSING_DEV_R,
            message: Some("ZFS-8000-2Q".to_owned()),
        };
        assert!(!missing.is_healthy());
        assert_eq!(missing.word(), Some("ZPOOL_STATUS_MISSING_DEV_R"));
        assert_eq!(missing.message(), Some("ZFS-8000-2Q"));
        assert_eq!(
            Status {
                code: 999,
                message: None
            }
            .word(),
            None
        );
    }
}
