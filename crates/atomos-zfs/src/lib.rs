// SPDX-License-Identifier: Apache-2.0

//! ZFS through its own libraries (decision 0054; the owner's yes of
//! 2026-12-22, evening item 6.1): libzfs for pools, `libzfs_core` for
//! datasets, libnvpair for the lists both speak -- of the one OpenZFS
//! release atomos builds, links and ships ([`atomos_zfs_model::pin`]),
//! through one generated binding and this checked layer over it. No
//! program of atomos runs `zpool` or `zfs`, and nothing here parses their
//! text.
//!
//! - [`Zfs`]: the libraries opened, the release they and the kernel's
//!   module are of held to the pin; pools created, found on their devices
//!   and imported; datasets made, their keys loaded from memory and let
//!   go of again.
//! - [`pool`]: an imported pool -- its state, the one reading every reader
//!   takes ([`atomos_zfs_model::state`]), its status, its properties, its
//!   scrub and trim, its history, its export.
//! - [`dataset`]: a dataset's properties, a snapshot's among them, and
//!   those it holds as it received them.
//! - Snapshots taken at one moment, bookmarked, listed, held -- lasting, or
//!   while a [`Held`] lives -- let go and destroyed one by one; a refusal
//!   for the pool's room asked again once ([`Zfs::settled`]).
//! - [`transfer`]: a snapshot sent raw, whole or from a bookmark, and
//!   received, never forced; a resume on the inter-site copy path alone.
//! - Delegation: a grant of the permissions atomos delegates
//!   ([`atomos_zfs_model::delegation`]) set and read back ([`Zfs::allow`]),
//!   and taken away and read back ([`Zfs::unallow`]).
//!
//! **What is not offered, by construction** (the owner's rule for every
//! binding: what is insecure is not in it): no forced import, no forced
//! export, no receive that rolls back or is forced, no send that is not
//! raw, no incremental from a snapshot rather than a bookmark, no resumable
//! receive but the inter-site path's, no channel program
//! (`lzc_channel_program` is not in the binding), no change of a key to
//! another's (`lzc_change_key` is not in it), no key read from a file --
//! a key is handed over from memory -- no permission delegated that sends
//! decrypted or receives with force, and no batch of snapshots destroyed
//! as one, which OpenZFS 2.4.5 does not keep atomic (zfsbinding's report,
//! §2.4). None of the calls it binds runs a channel program.
//!
//! Every public item names the C function it calls, as its doc alias, and
//! the header that declares it.
//!
//! A caller begins with [`Zfs::open`], and asks the libraries once they
//! open: here whether the pool `data` is there. On a machine whose kernel
//! has no ZFS module of the pinned release -- a build machine -- the opening
//! is refused, saying why, and nothing is asked:
//!
//! ```
//! use atomos_zfs::{Error, Zfs};
//!
//! let there = match Zfs::open() {
//!     Ok(zfs) => Some(zfs.exists("data")?),
//!     Err(refused @ (Error::Unreachable(_) | Error::Release { .. })) => {
//!         assert!(!atomos_error::said(&refused).is_empty());
//!         None
//!     }
//!     Err(other) => return Err(other.into()),
//! };
//! # let _ = there;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![deny(unsafe_code)]

mod codes;
pub mod dataset;
mod delegated;
mod error;
pub mod pool;
mod raw;
mod snapshots;
pub mod transfer;

use std::ffi::{CString, c_int};
use std::path::Path;

use atomos_zfs_model::encryption::Encryption;
use atomos_zfs_model::made::Made;
use atomos_zfs_model::names::Snapshot;
use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::pin;
use atomos_zfs_model::state::{self, PoolState};
use atomos_zfs_model::vdev::{self, Tree};

pub use error::{Error, KernelCode, LibraryCode, SearchCode};
pub use snapshots::{Held, Listed};

/// Where the kernel's module says its release, as `2.4.5-1`.
const MODULE_VERSION: &str = "/sys/module/zfs/version";

/// OpenZFS's libraries, open: libzfs and `libzfs_core`, of the pinned
/// release, beside a kernel module of the same.
#[derive(Debug)]
pub struct Zfs {
    /// libzfs, and with it `libzfs_core`, which `libzfs_init` initialises.
    library: raw::Library,
}

/// How long a raw wrapping key is, in bytes: `WRAPPING_KEY_LEN`
/// (`<sys/dsl_crypt.h>`, OpenZFS 2.4.5), which the kernel holds a key to.
pub const WRAPPING_KEY: usize = 32;

/// The number `encryption` has in `enum zio_encrypt` (`<sys/fs/zfs.h>`,
/// OpenZFS 2.4.5), as the kernel reads it.
fn numbered(encryption: Encryption) -> u64 {
    match encryption {
        Encryption::Aes256Gcm => u64::from(raw::ffi::ZIO_CRYPT_AES_256_GCM),
    }
}

/// A pool found on devices, not imported yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Found {
    /// Its configuration, as the labels of its devices say it.
    pub config: NvList,
    /// Its state, read from that configuration: how it would be imported.
    pub state: PoolState,
}

impl Zfs {
    /// The libraries opened (`libzfs_init()`, `<libzfs.h>`, OpenZFS 2.4.5,
    /// which initialises `libzfs_core` as well), once the kernel's
    /// module and the libraries are held to the pinned release: an image
    /// atomos built carries no other, so another is a machine changed by
    /// hand, refused before anything is asked of it.
    ///
    /// # Errors
    ///
    /// [`Error::Unreachable`] where ZFS's module is not loaded or
    /// `/dev/zfs` cannot be opened; [`Error::Release`] for a module or a
    /// library of another release.
    #[doc(alias = "libzfs_init")]
    #[doc(alias = "zfs_version_userland")]
    pub fn open() -> Result<Self, Error> {
        Self::opened(Path::new(MODULE_VERSION), &raw::version_userland())
    }

    /// The libraries opened as [`Zfs::open`] opens them, the release of the
    /// kernel's module read from `module` -- [`MODULE_VERSION`] -- and the
    /// libraries' as `userland` says it.
    fn opened(module: &Path, userland: &str) -> Result<Self, Error> {
        let release = std::fs::read_to_string(module).map_err(|error| {
            Error::Unreachable(format!(
                "its kernel module is not loaded ({}: {})",
                module.display(),
                atomos_error::said(&error)
            ))
        })?;
        let release = release.trim();
        if !pin::holds(release) {
            return Err(Error::Release {
                what: "kernel module",
                said: release.to_owned(),
            });
        }
        if !pin::holds(userland) {
            return Err(Error::Release {
                what: "library",
                said: userland.to_owned(),
            });
        }
        let library = raw::Library::init().ok_or_else(|| {
            Error::Unreachable(format!(
                "libzfs could not open /dev/zfs ({})",
                atomos_error::said(&std::io::Error::last_os_error())
            ))
        })?;
        Ok(Self { library })
    }

    /// Nothing where a call of libzfs answered `code` nought; libzfs's
    /// last error of what was `doing` else.
    fn refused_unless(&self, code: c_int, doing: String) -> Result<(), Error> {
        (code == 0).then_some(()).ok_or_else(|| self.refused(doing))
    }

    /// libzfs's last error, after a call that failed `doing`.
    fn refused(&self, doing: String) -> Error {
        Error::Library {
            doing,
            code: LibraryCode(u32::try_from(self.library.errno()).unwrap_or(u32::MAX)),
            description: self.library.description(),
        }
    }

    /// The imported pool `name`, opened even where it is faulted
    /// (`zpool_open_canfail()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where no pool of that name is imported;
    /// [`Error::Nul`].
    #[doc(alias = "zpool_open_canfail")]
    pub fn pool(&self, name: &str) -> Result<pool::Pool<'_>, Error> {
        let named = c_string(name)?;
        raw::PoolHandle::open(&self.library, &named)
            .map(|handle| pool::Pool::new(self, handle, name))
            .ok_or_else(|| self.refused(format!("opening the pool {name}")))
    }

    /// The state of the imported pool `name`, as [`pool::Pool::state`]
    /// reads it of the pool [`Zfs::pool`] opens.
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where no pool of that name is imported;
    /// [`Error::Nul`]; [`Error::Gone`] for a pool exported meanwhile; a
    /// configuration that cannot be read.
    #[doc(alias = "zpool_get_config")]
    pub fn state_of(&self, name: &str) -> Result<PoolState, Error> {
        self.pool(name)?.state()
    }

    /// The imported pool `name`, as [`Zfs::pool`] opens it; none where no
    /// pool of that name is imported (`EZFS_NOENT`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] for any other reason it is not opened;
    /// [`Error::Nul`].
    #[doc(alias = "zpool_open_canfail")]
    pub fn imported(&self, name: &str) -> Result<Option<pool::Pool<'_>>, Error> {
        match self.pool(name) {
            Ok(pool) => Ok(Some(pool)),
            Err(Error::Library { code, .. }) if code.0 == raw::ffi::EZFS_NOENT => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// The pool `name` created on the layout `tree`, with the pool's
    /// properties `properties` and its root dataset's `root`
    /// (`zpool_create()`, `<libzfs.h>`). libzfs looks at nothing a device
    /// holds: the look for a file system or a pool on a device is `zpool
    /// create`'s own (`is_device_in_use()`, `cmd/zpool/zpool_vdev.c`,
    /// OpenZFS 2.4.5), and `zpool_create()` refuses a device only where the
    /// kernel finds it held (`EBUSY`) -- so the caller looks at each device,
    /// opened alone, right before it hands it over
    /// (`atomos_pools_model::readied`).
    /// Each feature the kernel module loaded supports and the feature sets
    /// of the property `compatibility` name is enabled, as `zpool create -o
    /// compatibility=` enables them (`zpool_load_compat()`); every one the
    /// module supports where the property is not given, or is `off` --
    /// libzfs itself enables none, and a pool without them refuses even
    /// lz4 -- but one `properties` names, which is as it says, as `zpool
    /// create -o feature@<name>=` has it.
    /// The property `ashift` is set on each leaf as well, as `zpool create
    /// -o ashift=` sets it ([`Tree::nvroot`]).
    ///
    /// # Errors
    ///
    /// [`Error::Compatibility`], where the feature sets cannot be read
    /// whole; [`Error::Library`], with libzfs's reason; [`Error::Nul`]; a
    /// list that cannot be handed over.
    #[doc(alias = "zpool_create")]
    #[doc(alias = "zpool_load_compat")]
    pub fn create(
        &self,
        name: &str,
        tree: &Tree,
        properties: &[(&str, &str)],
        root: &[(&str, &str)],
    ) -> Result<(), Error> {
        // The block size on each leaf, as `zpool create -o ashift=` sets it:
        // a value that is no number is left to libzfs, which refuses it.
        let ashift = properties
            .iter()
            .find(|(property, _)| *property == vdev::ASHIFT)
            .and_then(|(_, value)| value.parse().ok());
        self.created(name, &tree.nvroot(ashift), properties, root)
    }

    /// The pool `name` created on the vdev tree `nvroot`, as
    /// [`Zfs::create`] creates it.
    fn created(
        &self,
        name: &str,
        nvroot: &NvList,
        properties: &[(&str, &str)],
        root: &[(&str, &str)],
    ) -> Result<(), Error> {
        let named = c_string(name)?;
        let tree = list(nvroot)?;
        let sets = properties
            .iter()
            .find(|(property, _)| *property == COMPATIBILITY)
            .map_or("", |(_, value)| *value);
        let features: Vec<String> = self
            .features(sets)?
            .iter()
            .map(|feature| format!("feature@{feature}"))
            .filter(|feature| !properties.iter().any(|(given, _)| given == feature))
            .collect();
        let properties: Vec<(&str, &str)> = properties
            .iter()
            .copied()
            .chain(features.iter().map(|feature| (feature.as_str(), "enabled")))
            .collect();
        let (properties, root) = (list(&strings(&properties))?, list(&strings(root))?);
        match self.library.create(&named, &tree, &properties, &root) {
            0 => Ok(()),
            _ => Err(self.refused(format!("creating the pool {name}"))),
        }
    }

    /// The pool features a pool [`Zfs::create`] creates with the feature
    /// sets `sets` -- the property `compatibility`'s value, empty where it
    /// is not given -- has enabled, in `spa_feature_table`'s order: each the
    /// kernel module loaded supports and the sets name, read by
    /// `zpool_load_compat()` as `zpool create -o compatibility=` reads them.
    ///
    /// # Errors
    ///
    /// [`Error::Compatibility`], where the sets cannot be read whole;
    /// [`Error::Nul`].
    #[doc(alias = "zpool_load_compat")]
    pub fn features(&self, sets: &str) -> Result<Vec<String>, Error> {
        let named = compatible_named(sets, self.library.compatible(&c_string(sets)?))?;
        Ok(enabled(&self.library.features(), &named))
    }

    /// The pools of the GUID `guid` whose labels the devices `devices`
    /// carry, and no other device's (`zpool_search_import()` with
    /// `libzfs_config_ops`, `<libzutil.h>`): each pool found, with its
    /// configuration and the state it would be imported in. No device is
    /// no search -- the library would read every device in `/dev` -- and
    /// finds none.
    ///
    /// # Errors
    ///
    /// [`Error::Search`], with libzutil's error and its reason --
    /// `LPC_EACCESS` where nothing is found and a device could not be
    /// opened for want of the right, which the caller may not take for a
    /// pool that is nowhere; [`Error::Packing`], where libnvpair could not
    /// pack what it found; [`Error::Nul`]; a list that cannot be read.
    #[doc(alias = "zpool_search_import")]
    pub fn search(&self, devices: &[&str], guid: u64) -> Result<Vec<Found>, Error> {
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let devices: Vec<CString> = devices
            .iter()
            .map(|one| c_string(one))
            .collect::<Result<_, _>>()?;
        found(self.library.search(&devices, guid), guid)
    }

    /// The pool `found` imported, under its own name, with the properties
    /// `properties` (`zpool_import_props()`, `<libzfs.h>`), on the host of
    /// the host ID `hostid` -- `/etc/hostid`'s, which ZFS's module reads:
    /// never forced -- a pool another host holds stays that host's, as
    /// `zpool import` without `-f` decides it, which the library leaves to
    /// its caller ([`state::claim`]) -- and nothing of it mounted.
    ///
    /// # Errors
    ///
    /// [`Error::Claimed`]; [`Error::Library`], with libzfs's reason; a list
    /// that cannot be handed over.
    #[doc(alias = "zpool_import_props")]
    pub fn import(
        &self,
        found: &Found,
        properties: &[(&str, &str)],
        hostid: u32,
    ) -> Result<(), Error> {
        if let Some(claim) = state::claim(&found.config, u64::from(hostid)) {
            return Err(Error::Claimed {
                pool: found.state.name.clone(),
                claim,
            });
        }
        let config = list(&found.config)?;
        let properties = list(&strings(properties))?;
        match self.library.import(&config, &properties) {
            0 => Ok(()),
            _ => Err(self.refused(format!("importing the pool {}", found.state.name))),
        }
    }

    /// Whether the dataset `name` exists (`lzc_exists()`,
    /// `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Nul`].
    #[doc(alias = "lzc_exists")]
    pub fn exists(&self, name: &str) -> Result<bool, Error> {
        Ok(self.library.exists(&c_string(name)?))
    }

    /// The filesystem `name` made, never mounted (`lzc_create()`,
    /// `<libzfs_core.h>`), with each of `made`: where `key` is given, its
    /// own encryption root, of the encryption `key.0`, wrapped by the raw
    /// key `key.1`, handed over from memory -- `keyformat=raw`,
    /// `keylocation=prompt`, and no file ever holds the key. The kernel
    /// reads the encryption and the key's format as the numbers of its own
    /// enumerations (`dsl_crypto_params_create_nvlist()`,
    /// `module/zfs/dsl_crypt.c`), and they are handed as those; each of
    /// `made` as [`Made::properties`] types it. A property the kernel
    /// refuses -- a reservation the pool has no room for -- refuses the
    /// making, the dataset made for it destroyed again; one cut between the
    /// two is left made without it (`zfs_ioc_create()`).
    ///
    /// # Errors
    ///
    /// [`Error::KeyLength`] for a key that is not [`WRAPPING_KEY`] bytes;
    /// [`Error::Kernel`], with the kernel's reason; [`Error::Nul`]; a list
    /// that cannot be handed over.
    #[doc(alias = "lzc_create")]
    pub fn make(
        &self,
        name: &str,
        key: Option<(Encryption, &[u8])>,
        made: &[Made],
    ) -> Result<(), Error> {
        let named = c_string(name)?;
        let properties = match key {
            Some((_, wrapping)) if wrapping.len() != WRAPPING_KEY => {
                return Err(Error::KeyLength(wrapping.len()));
            }
            Some((encryption, _)) => NvList::new()
                .with("encryption", Value::Uint64(numbered(encryption)))
                .with(
                    "keyformat",
                    Value::Uint64(u64::from(raw::ffi::ZFS_KEYFORMAT_RAW)),
                )
                .with("keylocation", Value::String("prompt".to_owned())),
            None => NvList::new(),
        };
        let properties = list(&atomos_zfs_model::made::listed(properties, made))?;
        match self
            .library
            .make(&named, &properties, key.map(|(_, wrapping)| wrapping))
        {
            0 => Ok(()),
            code => Err(Error::Kernel {
                doing: format!("making the dataset {name}"),
                code: KernelCode(code),
            }),
        }
    }

    /// The wrapping key `key` of the dataset `name` loaded, from memory
    /// (`lzc_load_key()`, `<libzfs_core.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::KeyLength`] for a key that is not [`WRAPPING_KEY`] bytes;
    /// [`Error::Kernel`] -- `EACCES` for a key that is not its own;
    /// [`Error::Nul`].
    #[doc(alias = "lzc_load_key")]
    pub fn load_key(&self, name: &str, key: &[u8]) -> Result<(), Error> {
        if key.len() != WRAPPING_KEY {
            return Err(Error::KeyLength(key.len()));
        }
        match self.library.load_key(&c_string(name)?, key) {
            0 => Ok(()),
            code => Err(Error::Kernel {
                doing: format!("loading the key of {name}"),
                code: KernelCode(code),
            }),
        }
    }

    /// The key of the dataset `name`, its own encryption root, let go of
    /// (`lzc_unload_key()`, `<libzfs_core.h>`): what of it is mounted
    /// must be unmounted first.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`] -- `EACCES` where no key of it is loaded,
    /// `EBUSY` where it, or a snapshot of it, is still mounted;
    /// [`Error::Nul`].
    #[doc(alias = "lzc_unload_key")]
    pub fn unload_key(&self, name: &str) -> Result<(), Error> {
        match self.library.unload_key(&c_string(name)?) {
            0 => Ok(()),
            code => Err(Error::Kernel {
                doing: format!("letting go of the key of {name}"),
                code: KernelCode(code),
            }),
        }
    }

    /// The filesystem or volume `name`, opened (`zfs_open()`,
    /// `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where there is no such dataset; [`Error::Nul`].
    #[doc(alias = "zfs_open")]
    pub fn dataset(&self, name: &str) -> Result<dataset::Dataset<'_>, Error> {
        self.handled(
            name,
            raw::ffi::ZFS_TYPE_FILESYSTEM | raw::ffi::ZFS_TYPE_VOLUME,
        )
    }

    /// The snapshot `snapshot`, opened as a dataset whose properties --
    /// its user properties among them -- are read and set as a
    /// filesystem's (`zfs_open()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where there is no such snapshot; [`Error::Nul`].
    #[doc(alias = "zfs_open")]
    pub fn snapshot_dataset(&self, snapshot: &Snapshot) -> Result<dataset::Dataset<'_>, Error> {
        self.handled(snapshot.as_str(), raw::ffi::ZFS_TYPE_SNAPSHOT)
    }

    /// The dataset `name` of one of the kinds `kinds`, opened.
    fn handled(
        &self,
        name: &str,
        kinds: raw::ffi::zfs_type_t,
    ) -> Result<dataset::Dataset<'_>, Error> {
        let named = c_string(name)?;
        raw::DatasetHandle::open(&self.library, &named, kinds)
            .map(|handle| dataset::Dataset::new(self, handle, name))
            .ok_or_else(|| self.refused(format!("opening the dataset {name}")))
    }
}

/// `text` as C takes it.
///
/// # Errors
///
/// [`Error::Nul`] for a text with a NUL.
pub(crate) fn c_string(text: &str) -> Result<CString, Error> {
    CString::new(text).map_err(|_| Error::Nul(text.to_owned()))
}

/// `pairs` as a list of strings, as libzfs takes properties.
pub(crate) fn strings(pairs: &[(&str, &str)]) -> NvList {
    pairs.iter().fold(NvList::new(), |list, (name, value)| {
        list.with(name, Value::String((*value).to_owned()))
    })
}

/// The pools a search for the pool `guid` found, read of what the search
/// answered (`searched`): each list of its answer a pool's configuration
/// and its state, anything else in it passed over; the search's error
/// where it answered none, or where nothing is found and a device was
/// refused to it.
fn found(searched: Result<raw::Searched, raw::Unsearched>, guid: u64) -> Result<Vec<Found>, Error> {
    let doing = || format!("looking for the pool {guid} on its devices");
    let searched = searched.map_err(|unsearched| match unsearched {
        raw::Unsearched::Refused(code, description) => Error::Search {
            doing: doing(),
            code: SearchCode(code),
            description,
        },
        raw::Unsearched::Unpacked(errno) => Error::Packing {
            doing: doing(),
            errno,
        },
    })?;
    let found: Result<Vec<Found>, Error> = nvlist::read(&searched.packed)?
        .pairs()
        .iter()
        .filter_map(|(_, value)| match value {
            Value::NvList(config) => Some(config),
            _ => None,
        })
        .map(|config| {
            Ok(Found {
                state: state::read(config)?,
                config: config.clone(),
            })
        })
        .collect();
    match (searched.denied, found) {
        (Some((code, description)), Ok(found)) if found.is_empty() => Err(Error::Search {
            doing: doing(),
            code: SearchCode(code),
            description,
        }),
        (_, found) => found,
    }
}

/// The pool property that names the feature sets a pool is created with.
const COMPATIBILITY: &str = atomos_zfs_model::compatibility::PROPERTY;

/// Which features, in the table's order, the feature sets `sets` name, as
/// `zpool_load_compat()` answered (`compatible`): a feature unknown in a
/// set OpenZFS ships taken as `zpool create` takes it, a warning; anything
/// else unread refused, as `zpool create` refuses it.
///
/// # Errors
///
/// [`Error::Compatibility`], with libzfs's report.
fn compatible_named(sets: &str, compatible: raw::Compatible) -> Result<Vec<bool>, Error> {
    match compatible.status {
        raw::ffi::ZPOOL_COMPATIBILITY_OK | raw::ffi::ZPOOL_COMPATIBILITY_WARNTOKEN => {
            Ok(compatible.named)
        }
        _ => Err(Error::Compatibility {
            sets: sets.to_owned(),
            report: compatible.report,
        }),
    }
}

/// The name of each of `features` -- in the table's order, each its name
/// and whether the kernel module supports it -- that the module supports
/// and `named` names at its place.
fn enabled(features: &[(String, bool)], named: &[bool]) -> Vec<String> {
    features
        .iter()
        .zip(named)
        .filter(|((_, supported), named)| *supported && **named)
        .map(|((name, _), _)| name.clone())
        .collect()
}

/// `list` packed and unpacked into a list the library is given.
///
/// # Errors
///
/// [`Error::Unencodable`]; [`Error::Unpackable`] where libnvpair refuses
/// it.
pub(crate) fn list(list: &NvList) -> Result<raw::List, Error> {
    raw::List::unpack(&list.encoded()?).map_err(Error::Unpackable)
}

#[cfg(test)]
mod tests {
    use atomos_zfs_model::nvlist::{NvList, Value, read};

    use super::{
        Encryption, Error, Found, c_string, compatible_named, enabled, found, list, numbered, raw,
        strings,
    };

    /// Verifies: REQ-ZFS-6. Technique: equivalence partitioning of the
    /// features: supported and named, supported and not named, named and
    /// not supported, every one named; and of what
    /// `zpool_load_compat()` answers: read, read with a warning, and each
    /// refusal. Oracle: specification (`zpool create -o compatibility=`,
    /// `cmd/zpool/zpool_main.c`, OpenZFS 2.4.5: a feature is added where
    /// the module supports it and the set names it).
    #[test]
    fn a_pool_is_created_with_the_features_its_sets_name_and_the_module_has() {
        let features = [
            ("async_destroy".to_owned(), true),
            ("fast_dedup".to_owned(), true),
            ("not_in_the_module".to_owned(), false),
            ("lz4_compress".to_owned(), true),
        ];
        let named = [true, false, true, true];
        assert_eq!(
            enabled(&features, &named),
            ["async_destroy", "lz4_compress"]
        );
        // Every feature named, as for no set or `off`: those the module has.
        assert_eq!(
            enabled(&features, &[true; 4]),
            ["async_destroy", "fast_dedup", "lz4_compress"]
        );
        let answered = |status| raw::Compatible {
            status,
            named: named.to_vec(),
            report: "said".to_owned(),
        };
        for read in [
            raw::ffi::ZPOOL_COMPATIBILITY_OK,
            raw::ffi::ZPOOL_COMPATIBILITY_WARNTOKEN,
        ] {
            assert_eq!(
                compatible_named("openzfs-2.4", answered(read)).expect("read"),
                named
            );
        }
        for refused in [
            raw::ffi::ZPOOL_COMPATIBILITY_BADFILE,
            raw::ffi::ZPOOL_COMPATIBILITY_BADTOKEN,
            raw::ffi::ZPOOL_COMPATIBILITY_NOFILES,
        ] {
            assert!(matches!(
                compatible_named("openzfs-2.4", answered(refused)),
                Err(Error::Compatibility { sets, report })
                    if sets == "openzfs-2.4" && report == "said"
            ));
        }
    }

    /// Verifies: REQ-ZFS-6, REQ-ZFS-10. Technique: equivalence partitioning
    /// of what a search answers: no list, packed or not; bytes that are no
    /// list; a list holding no pool but a pair that is no list, a pool, or
    /// a configuration no pool's, each with a device refused to it and
    /// without -- the refusal said only where nothing is found.
    /// Oracle: specification (`zpool_search_import()` answers a list of
    /// the pools found, each a list).
    #[test]
    fn a_search_s_answer_is_read_as_its_pools_or_its_error() {
        let doing = "looking for the pool 7 on its devices";
        assert!(matches!(
            found(Err(raw::Unsearched::Unpacked(12)), 7),
            Err(Error::Packing { doing: said, errno: 12 }) if said == doing
        ));
        assert!(matches!(
            found(Err(raw::Unsearched::Refused(2003, "no such pool".to_owned())), 7),
            Err(Error::Search { doing: said, .. }) if said == doing
        ));
        let packed = NvList::new()
            .with("version", Value::Uint64(5000))
            .encoded()
            .expect("encoded");
        let answered = |denied| {
            found(
                Ok(raw::Searched {
                    packed: packed.clone(),
                    denied,
                }),
                7,
            )
        };
        assert!(matches!(answered(None), Ok(found) if found.is_empty()));
        assert!(matches!(
            answered(Some((2006, "permission denied".to_owned()))),
            Err(Error::Search { code, description, .. })
                if code.0 == 2006 && description == "permission denied"
        ));
        let pool = NvList::new()
            .with("name", Value::String("data".to_owned()))
            .with("pool_guid", Value::Uint64(7))
            .with(
                "vdev_tree",
                Value::NvList(
                    NvList::new()
                        .with("type", Value::String("root".to_owned()))
                        .with("vdev_stats", Value::Uint64Array(vec![0; 37])),
                ),
            );
        let pools = |config: NvList, denied| {
            let packed = NvList::new()
                .with("version", Value::Uint64(5000))
                .with("data", Value::NvList(config))
                .encoded()
                .expect("encoded");
            found(Ok(raw::Searched { packed, denied }), 7)
        };
        let one = |found: &[Found]| matches!(found, [pool] if pool.state.name == "data" && pool.state.guid == 7);
        assert!(matches!(pools(pool.clone(), None), Ok(found) if one(&found)));
        assert!(matches!(
            pools(pool, Some((2006, "permission denied".to_owned()))),
            Ok(found) if one(&found)
        ));
        assert!(matches!(
            pools(NvList::new(), None),
            Err(Error::Incomplete(_))
        ));
        assert!(matches!(
            found(
                Ok(raw::Searched {
                    packed: vec![0xff; 3],
                    denied: None,
                }),
                7
            ),
            Err(Error::Malformed(_))
        ));
    }

    /// Verifies: REQ-ZFS-1. Technique: property of the boundary, a list
    /// over every type handed to libnvpair and packed back. Oracle:
    /// libnvpair 2.4.5 itself.
    ///
    /// Verifies: ZF-4, ZF-6
    #[test]
    fn a_list_crosses_into_libnvpair_and_back_unchanged() {
        let inner = NvList::new().with("flag", Value::Boolean);
        let sent = NvList::new()
            .with("number", Value::Uint64(u64::MAX))
            .with("text", Value::String("data/home".to_owned()))
            .with("signed", Value::Int8(-3))
            .with("short", Value::Uint16(65535))
            .with("bytes", Value::ByteArray(vec![1, 2, 3]))
            .with(
                "strings",
                Value::StringArray(vec!["a".to_owned(), String::new()]),
            )
            .with("empty", Value::Uint64Array(Vec::new()))
            .with("list", Value::NvList(inner.clone()))
            .with("lists", Value::NvListArray(vec![inner.clone(), inner]));
        let handed = list(&sent).map_err(|error| atomos_error::said(&error));
        let Ok(handed) = handed else {
            panic!("not handed over: {handed:?}");
        };
        // libnvpair packs into the size it reckons first, which counts
        // the empty array's count word it does not write: its bytes are the
        // model's, then noughts.
        let back = handed.packed().unwrap_or_default();
        let ours = sent.encoded().unwrap_or_default();
        assert_eq!(&back[..ours.len()], ours.as_slice());
        assert_eq!(&back[ours.len()..], &[0, 0, 0, 0]);
        assert_eq!(read(&back), Ok(sent));
    }

    /// Verifies: REQ-ZFS-1. Technique: error guessing, bytes libnvpair
    /// refuses. Oracle: libnvpair 2.4.5 itself.
    ///
    /// Verifies: ZF-4
    #[test]
    fn libnvpair_refuses_what_is_no_packed_list() {
        assert!(super::raw::List::unpack(&[1, 1, 0, 0, 0, 0]).is_err());
    }

    /// Verifies: REQ-ZFS-7. Technique: equivalence partitioning of a
    /// name. Oracle: specification.
    ///
    /// Verifies: ZF-3
    #[test]
    fn a_name_with_a_nul_is_refused_before_c_sees_it() {
        assert!(matches!(c_string("a\0b"), Err(Error::Nul(name)) if name == "a\0b"));
        assert_eq!(
            strings(&[("cachefile", "none")]),
            NvList::new().with("cachefile", Value::String("none".to_owned()))
        );
    }

    /// Verifies: REQ-ZFS-7. Technique: equivalence partitioning of the
    /// encryptions atomos makes. Oracle: `enum zio_encrypt` of 2.4.5's
    /// `<sys/fs/zfs.h>`, where AES-256-GCM is the ninth.
    #[test]
    fn the_one_encryption_made_is_numbered_as_zfs_has_it() {
        assert_eq!(numbered(Encryption::Aes256Gcm), 8);
    }

    /// Whether this machine's `/dev/zfs` opens for reading and writing: the
    /// one condition on which libzfs opens once the releases hold.
    fn zfs_opens() -> bool {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")
            .is_ok()
    }

    /// What opening the libraries says, beside a module that says
    /// `module` -- none: no module -- and libraries that say `userland`.
    fn opened_beside(module: Option<&str>, userland: &str) -> Result<(), String> {
        let at = tempfile::tempdir().expect("a directory");
        let version = at.path().join("version");
        if let Some(module) = module {
            std::fs::write(&version, module).expect("written");
        }
        super::Zfs::opened(&version, userland)
            .map(drop)
            .map_err(|error| {
                atomos_error::said(&error).replace(&*at.path().to_string_lossy(), "<at>")
            })
    }

    /// Verifies: REQ-ZFS-5. Technique: equivalence partitioning of what
    /// the kernel's module and the libraries say, and of the machine, with
    /// ZFS's device and without. Oracle: specification (the pin, and
    /// `libzfs_init` answers null where `/dev/zfs` does not open).
    #[test]
    fn the_libraries_open_only_beside_a_module_and_libraries_of_the_pin() {
        assert_eq!(
            opened_beside(None, "zfs-2.4.5-1"),
            Err(
                "ZFS cannot be reached: its kernel module is not loaded (<at>/version: No such \
                 file or directory (os error 2))"
                    .to_owned()
            )
        );
        assert_eq!(
            opened_beside(Some("2.4.4-1\n"), "zfs-2.4.5-1"),
            Err(
                "the kernel module is of OpenZFS \"2.4.4-1\", not of 2.4.5 that atomos built it \
                 with: the machine was changed outside atomos"
                    .to_owned()
            )
        );
        assert_eq!(
            opened_beside(Some("2.4.5-1\n"), "zfs-2.4.6-1"),
            Err(
                "the library is of OpenZFS \"zfs-2.4.6-1\", not of 2.4.5 that atomos built it \
                 with: the machine was changed outside atomos"
                    .to_owned()
            )
        );
        let pinned = opened_beside(Some("2.4.5-1\n"), "zfs-2.4.5-1");
        if zfs_opens() {
            assert_eq!(pinned, Ok(()));
        } else {
            let why = pinned.expect_err("no library where /dev/zfs does not open");
            assert!(
                why.starts_with("ZFS cannot be reached: libzfs could not open /dev/zfs ("),
                "{why}"
            );
        }
    }

    /// The items `bindings.list` names, without its comments.
    fn listed() -> Vec<&'static str> {
        include_str!("../bindings.list")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
            .map(str::trim)
            .collect()
    }

    /// Verifies: REQ-ZFS-1. Technique: exhaustive over the list and the
    /// generated file. Oracle: `bindings.list`, the allowlist `cargo xtask
    /// build binding` hands bindgen (§3: the binding is generated, never
    /// written by hand).
    ///
    /// Verifies: ZF-1
    #[test]
    fn the_binding_declares_the_list_and_nothing_else() {
        let generated = include_str!("raw/ffi.rs");
        let listed = listed();
        for item in &listed {
            let declared = ["fn", "type", "struct", "const", "static", "static mut"]
                .iter()
                .any(|kind| {
                    generated.contains(&format!("{kind} {item}:"))
                        || generated.contains(&format!("{kind} {item}("))
                        || generated.contains(&format!("{kind} {item} "))
                })
                || generated.contains(&format!("as {item};"));
            assert!(declared, "{item} of bindings.list is not declared");
        }
        // Every function and every static the library is called through
        // is one the list names: what the types they take drag in is
        // never called.
        for line in generated.lines().map(str::trim) {
            let Some(rest) = line
                .strip_prefix("pub fn ")
                .or_else(|| line.strip_prefix("pub static mut "))
                .or_else(|| line.strip_prefix("pub static "))
            else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            assert!(
                listed.contains(&name.as_str()),
                "{name} is not on bindings.list"
            );
        }
        // No link attribute: the build script is the one way the libraries
        // are linked.
        assert!(!generated.contains("#[link("), "a link attribute in ffi.rs");
    }

    /// Verifies: REQ-ZFS-5. Technique: a worked example, the one pin.
    /// Oracle: `atomos-sysroot`'s own answer of its component openzfs
    /// (`atomos_sysroot::identified`, what `cargo xtask build binding` names
    /// the headers by) and the release atomos builds, links and ships
    /// ([`atomos_zfs_model::pin::VERSION`]) -- the binding is generated from
    /// the sysroot's headers of that release, under the pin whose SHA-256
    /// atomos-sysroot computes, so a pin or a release that moves fails here
    /// until the binding is generated again.
    #[test]
    fn the_binding_names_the_sysroot_s_pin_of_the_release_atomos_builds() {
        let pins = atomos_sysroot::components().expect("every pin reads");
        let answer = atomos_sysroot::identified(std::path::Path::new("/"), &pins);
        let words: Vec<&str> = answer
            .lines()
            .find_map(|line| line.strip_prefix("component openzfs "))
            .expect("the sysroot pins openzfs")
            .split(' ')
            .collect();
        let [release, digest] = words[..] else {
            panic!("a release and a digest: {words:?}");
        };
        assert_eq!(release, atomos_zfs_model::pin::VERSION);
        let generated = include_str!("raw/ffi.rs");
        assert!(
            generated.contains(&format!(
                "\n// openzfs {release}, usr/include/libzfs usr/include/libspl\n// {digest}\n"
            )),
            "the binding's header names another release or pin than {release} {digest}"
        );
    }

    /// Implemented for every type with the parameter `()`, and with `u8`
    /// for a type that is `Send`, or `Sync` below: naming the item of a
    /// type that is both is ambiguous, which does not compile.
    trait OneIfNotSend<A> {
        /// Nothing: its name is what is asked.
        fn named() {}
    }
    impl<T: ?Sized> OneIfNotSend<()> for T {}
    impl<T: ?Sized + Send> OneIfNotSend<u8> for T {}

    /// As [`OneIfNotSend`], for `Sync`.
    trait OneIfNotSync<A> {
        /// Nothing: its name is what is asked.
        fn named() {}
    }
    impl<T: ?Sized> OneIfNotSync<()> for T {}
    impl<T: ?Sized + Sync> OneIfNotSync<u8> for T {}

    /// Requirement: §3, libzfs's handles are not safe to share between
    /// threads. Technique: a compile-time check over every handle type --
    /// the test does not compile where one is `Send` or `Sync`. Oracle:
    /// specification (libzfs's handles carry no lock).
    ///
    /// Verifies: ZF-7
    #[test]
    fn no_handle_of_the_library_crosses_or_is_shared_between_threads() {
        use super::raw::{DatasetHandle, Library, List, PoolHandle};
        <Library as OneIfNotSend<_>>::named();
        <Library as OneIfNotSync<_>>::named();
        <List as OneIfNotSend<_>>::named();
        <List as OneIfNotSync<_>>::named();
        <PoolHandle<'static> as OneIfNotSend<_>>::named();
        <PoolHandle<'static> as OneIfNotSync<_>>::named();
        <DatasetHandle<'static> as OneIfNotSend<_>>::named();
        <DatasetHandle<'static> as OneIfNotSync<_>>::named();
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the binding's own tests make, change and destroy the pools of files they made"
    )]
    mod pools_of_files {
        //! The binding's calls of snapshots, bookmarks, holds, sends, receives,
        //! delegation and members on real pools: pools of files, made in a
        //! directory of the test's own and exported and deleted when it ends.
        //!
        //! They run where `/dev/zfs` opens -- as root on the pooled machine, where
        //! the M19.51 QEMU test runs this crate's tests
        //! (`crates/atomos-cli/tests/acceptance/pooled.rs`, `binding_held_where_zfs_is`)
        //! with the image's own OpenZFS, the pinned release -- and never on a
        //! build machine, where pools would be the kernel's, shared by every run
        //! (the build VMs have no ZFS module). There each test holds the other
        //! half of its partition: ZFS cannot be reached, and nothing is made.

        use std::fs::File;
        use std::hash::{DefaultHasher, Hasher as _};
        use std::io::{Read as _, Write as _};
        use std::os::fd::AsFd as _;
        use std::os::unix::fs::FileExt as _;
        use std::path::{Path, PathBuf};

        use atomos_syscall::mount::{MountFlags, UnmountFlags, mount, unmount};
        use atomos_zfs_model::delegation::{Grant, Permission, Permissions, Scope, Who};
        use atomos_zfs_model::names::{Dataset, HoldTag, Snapshot, UserProperty};
        use atomos_zfs_model::nvlist::{NvList, Value};
        use atomos_zfs_model::resume::{OutOfScope, Remainder};
        use atomos_zfs_model::state::{Device, Health};
        use atomos_zfs_model::vdev;

        use crate::dataset::Property;
        use crate::pool::Offline;
        use crate::transfer::{InterSite, Stream};
        use crate::{Encryption, Error, Zfs};

        /// A wrapping key, 32 bytes.
        const KEY: [u8; 32] = [7; 32];

        /// The size of each file a pool is made of: 256 MiB, four times ZFS's
        /// least (`SPA_MINDEVSIZE`, 64 MiB), sparse until written.
        const FILE: u64 = 256 << 20;

        /// `ZPOOL_CONFIG_SPARES` (`<sys/fs/zfs.h>`): a pool's spares in its vdev
        /// tree, which the model's layout has none of.
        const SPARES: &str = "spares";

        /// `EBUSY`.
        const BUSY: i32 = 16;

        /// `EACCES`: what the kernel answers a key let go of where none is
        /// loaded.
        const DENIED: i32 = 13;

        /// `ETXTBSY`: what the kernel answers a receive over a dataset changed
        /// since its newest snapshot, without force.
        const CHANGED: i32 = 26;

        /// `ENOENT`: what the kernel names a hold of a snapshot that is not there,
        /// and a release of a hold that is not, in the call's failures.
        const GONE: i32 = 2;

        /// Whether this machine's `/dev/zfs` opens for reading and writing.
        fn zfs_opens() -> bool {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/zfs")
                .is_ok()
        }

        /// The libraries opened where ZFS is; none where it is not, after holding
        /// that they are refused there as unreachable.
        fn opened() -> Option<Zfs> {
            if !zfs_opens() {
                assert!(
                    matches!(Zfs::open(), Err(Error::Unreachable(_))),
                    "ZFS was reached where /dev/zfs does not open"
                );
                return None;
            }
            match Zfs::open() {
                Ok(zfs) => Some(zfs),
                Err(error) => panic!(
                    "ZFS did not open where /dev/zfs does: {}",
                    atomos_error::said(&error)
                ),
            }
        }

        /// A pool of files in a directory of the test's own, and the mounts made
        /// of it: each mount let go and the pool exported when dropped -- what the
        /// directory's own guard cannot release, a pool and a mount being the
        /// kernel's -- and the directory removed after them.
        struct Lab<'a> {
            /// The libraries.
            zfs: &'a Zfs,
            /// The pool's name.
            pool: String,
            /// The directory of its files and mounts, removed after the pool is
            /// exported.
            directory: tempfile::TempDir,
            /// Its mounts, newest last.
            mounts: Vec<PathBuf>,
            /// Whether its pool was exported already, which its drop then leaves.
            exported: bool,
        }

        impl<'a> Lab<'a> {
            /// The pool `name` made of `files` files of [`FILE`] bytes -- a mirror
            /// of them where `mirrored`, else the first alone -- and the file
            /// `spare` its spare where asked; compression off, so that what is
            /// written takes its size.
            fn new(
                zfs: &'a Zfs,
                name: &str,
                files: &[&str],
                mirrored: bool,
                spare: Option<&str>,
            ) -> Self {
                Self::with(zfs, name, (files, mirrored, spare), &[])
            }

            /// The pool `name` made as [`Lab::new`] makes it, on `files`, a
            /// mirror of them where `mirrored`, beside the spare `spare`, and
            /// created with the pool's own properties `properties` besides.
            fn with(
                zfs: &'a Zfs,
                name: &str,
                (files, mirrored, spare): (&[&str], bool, Option<&str>),
                properties: &[(&str, &str)],
            ) -> Self {
                let pool = format!("{name}{}", std::process::id());
                let directory = tempfile::tempdir().expect("the lab's directory");
                let made = |file: &str| {
                    let path = directory.path().join(file);
                    File::create(&path)
                        .and_then(|made| made.set_len(FILE))
                        .expect("a pool's file");
                    path.to_string_lossy().into_owned()
                };
                let leaves: Vec<NvList> = files.iter().map(|file| file_leaf(&made(file))).collect();
                let children = if mirrored {
                    vec![
                        NvList::new()
                            .with(vdev::TYPE, Value::String(vdev::MIRROR.to_owned()))
                            .with(vdev::IS_LOG, Value::Uint64(0))
                            .with(vdev::CHILDREN, Value::NvListArray(leaves)),
                    ]
                } else {
                    leaves
                        .into_iter()
                        .map(|leaf| leaf.with(vdev::IS_LOG, Value::Uint64(0)))
                        .collect()
                };
                let mut root = NvList::new()
                    .with(vdev::TYPE, Value::String(vdev::ROOT.to_owned()))
                    .with(vdev::CHILDREN, Value::NvListArray(children));
                if let Some(spare) = spare {
                    root = root.with(SPARES, Value::NvListArray(vec![file_leaf(&made(spare))]));
                }
                let properties: Vec<(&str, &str)> = [("cachefile", "none")]
                    .into_iter()
                    .chain(properties.iter().copied())
                    .collect();
                let created = zfs.created(
                    &pool,
                    &root,
                    &properties,
                    &[("compression", "off"), ("mountpoint", "none")],
                );
                if let Err(error) = created {
                    panic!(
                        "the pool {pool} was not made: {}",
                        atomos_error::said(&error)
                    );
                }
                Self {
                    zfs,
                    pool,
                    directory,
                    mounts: Vec::new(),
                    exported: false,
                }
            }

            /// The pool exported while its files stay, as a pool another machine
            /// left behind.
            fn exported(&mut self) {
                self.opened().export().expect("the lab's pool exported");
                self.exported = true;
            }

            /// The path of the lab's file `file`.
            fn file(&self, file: &str) -> String {
                self.directory
                    .path()
                    .join(file)
                    .to_string_lossy()
                    .into_owned()
            }

            /// The dataset `name` below the pool.
            fn dataset(&self, name: &str) -> Dataset {
                Dataset::new(&format!("{}/{name}", self.pool)).expect("a dataset's name")
            }

            /// The filesystem `name` made below the pool, encrypted by [`KEY`]
            /// where `encrypted`.
            fn made(&self, name: &str, encrypted: bool) -> Dataset {
                let dataset = self.dataset(name);
                let key = encrypted.then_some((Encryption::Aes256Gcm, KEY.as_slice()));
                if let Err(error) = self.zfs.make(dataset.as_str(), key, &[]) {
                    panic!("{dataset} was not made: {}", atomos_error::said(&error));
                }
                dataset
            }

            /// `dataset` mounted in the lab's directory, where it is answered.
            fn mounted(&mut self, dataset: &Dataset) -> PathBuf {
                let at = self
                    .directory
                    .path()
                    .join(format!("mount-{}", self.mounts.len()));
                std::fs::create_dir_all(&at).expect("a mount point");
                mount(dataset.as_str(), &at, "zfs", MountFlags::empty(), "zfsutil")
                    .unwrap_or_else(|errno| panic!("{dataset} was not mounted: {errno:?}"));
                self.mounts.push(at.clone());
                at
            }

            /// The newest mount let go.
            fn unmounted(&mut self) {
                if let Some(at) = self.mounts.pop() {
                    unmount(&at, UnmountFlags::empty()).unwrap_or_else(|errno| {
                        panic!("{} was not unmounted: {errno:?}", at.display())
                    });
                }
            }

            /// `stream` sent into a file of the lab's, named `name`.
            fn sent(&self, stream: &Stream, name: &str) -> PathBuf {
                let path = self.directory.path().join(name);
                let file = File::create(&path).expect("a stream's file");
                if let Err(error) = self.zfs.send(stream, file.as_fd()) {
                    panic!("{stream:?} was not sent: {}", atomos_error::said(&error));
                }
                path
            }

            /// The stream in the file `path` received as `into`, with the received
            /// properties `properties`.
            fn received(
                &self,
                path: &Path,
                into: &Snapshot,
                properties: &[(&UserProperty, &str)],
            ) -> Result<(), Error> {
                let file = File::open(path).expect("a stream's file");
                self.zfs.receive(into, properties, file.as_fd())
            }

            /// The pool, opened.
            fn opened(&self) -> crate::pool::Pool<'a> {
                self.zfs.pool(&self.pool).expect("the lab's pool")
            }
        }

        impl Drop for Lab<'_> {
            fn drop(&mut self) {
                while !self.mounts.is_empty() {
                    self.unmounted();
                }
                if self.exported {
                    return;
                }
                let exported = self
                    .zfs
                    .pool(&self.pool)
                    .and_then(crate::pool::Pool::export);
                if !std::thread::panicking() {
                    assert!(
                        exported.is_ok(),
                        "the lab's pool was not exported: {exported:?}"
                    );
                }
            }
        }

        /// A file's leaf of a vdev tree: as `make_leaf_vdev` makes one of a regular
        /// file.
        fn file_leaf(path: &str) -> NvList {
            NvList::new()
                .with(vdev::PATH, Value::String(path.to_owned()))
                .with(vdev::TYPE, Value::String("file".to_owned()))
        }

        /// `bytes` bytes written to the file `path`, which is made, and synced.
        fn written(path: &Path, bytes: usize) {
            let mut file = File::create(path).expect("a file to write");
            let block: Vec<u8> = (0..1_u32 << 20)
                .map(|at| (at.wrapping_mul(2_654_435_761) >> 24).to_le_bytes()[0])
                .collect();
            let mut left = bytes;
            while left > 0 {
                let now = left.min(block.len());
                file.write_all(&block[..now]).expect("written");
                left -= now;
            }
            file.sync_all().expect("synced");
        }

        /// The GUIDs of `dataset`'s snapshots, oldest first.
        fn guids(zfs: &Zfs, dataset: &Dataset) -> Vec<u64> {
            zfs.snapshots(dataset)
                .expect("the snapshots")
                .iter()
                .map(|listed| listed.guid)
                .collect()
        }

        /// The user properties of `dataset`'s snapshots, oldest first, as
        /// the listing carries them.
        fn generations(zfs: &Zfs, dataset: &Dataset) -> Vec<Vec<(String, String)>> {
            zfs.snapshots(dataset)
                .expect("the snapshots")
                .into_iter()
                .map(|listed| listed.properties)
                .collect()
        }

        /// What the copy `target` of `source` holds as received, and what it
        /// is: the names of what the receive was handed, and at most those of
        /// the encryption a raw stream carries in its begin record -- what the
        /// restore's check holds a fetched dataset to (Q-454) -- and nothing
        /// for the source, made here; a filesystem sealed as its sender, and
        /// its newest snapshot of the GUID `guid`, with the bytes written.
        fn received_as_sent(zfs: &Zfs, source: &Dataset, target: &Dataset, guid: u64) {
            let received = zfs.dataset(target.as_str()).expect("the target");
            // The names of what the receive was handed, and at most those of
            // the encryption a raw stream carries in its begin record -- what
            // the restore's check holds a fetched dataset to (Q-454).
            let names = received.received_properties().expect("read");
            assert!(
                names.iter().any(|name| name == "atomos:generation"),
                "{names:?}"
            );
            assert!(
                names.iter().all(|name| [
                    "atomos:generation",
                    "encryption",
                    "encryptionroot",
                    "keyformat",
                    "keylocation",
                    "pbkdf2iters",
                    "pbkdf2salt"
                ]
                .contains(&name.as_str())),
                "nothing the stream did not carry: {names:?}"
            );
            assert_eq!(
                zfs.dataset(source.as_str())
                    .and_then(|made| made.received_properties())
                    .expect("read"),
                Vec::<String>::new(),
                "a dataset made here received nothing"
            );
            let sealed = [
                (Property::Type, "filesystem"),
                (Property::Encryption, "aes-256-gcm"),
                (Property::EncryptionRoot, target.as_str()),
                (Property::KeyFormat, "raw"),
                (Property::VolMode, "default"),
            ];
            for (property, value) in sealed {
                assert_eq!(
                    received.property(property).as_deref(),
                    Some(value),
                    "{property:?}"
                );
            }
            let copy = zfs
                .snapshot_dataset(&target.snapshot("atomos-2").expect("a name"))
                .expect("the copy's snapshot");
            assert_eq!(copy.property(Property::Type).as_deref(), Some("snapshot"));
            assert_eq!(
                copy.property(Property::Guid)
                    .and_then(|text| text.parse().ok()),
                Some(guid),
                "the snapshot's GUID, as the listing reads it"
            );
            let logical: u64 = copy
                .property(Property::LogicalReferenced)
                .and_then(|bytes| bytes.parse().ok())
                .expect("a number of bytes");
            assert!(
                logical >= 8 << 20,
                "the two files written, uncompressed: {logical}"
            );
        }

        /// The one user property `atomos:generation`, of `value`.
        fn named(value: &str) -> Vec<(String, String)> {
            vec![("atomos:generation".to_owned(), value.to_owned())]
        }

        /// The kernel's error number of `result`, where it is the kernel's.
        fn kernel<T: std::fmt::Debug>(result: Result<T, Error>) -> i32 {
            match result {
                Err(Error::Kernel { code, .. }) => code.number(),
                other => panic!("not the kernel's refusal: {other:?}"),
            }
        }

        /// The leaves under `device`, by their paths and health.
        fn leaves(device: &Device) -> Vec<(String, Health)> {
            if device.children.is_empty() {
                return vec![(device.path.clone().unwrap_or_default(), device.health)];
            }
            device.children.iter().flat_map(leaves).collect()
        }

        /// Verifies: REQ-ZFS-24. Technique: partition. Oracle: specification
        /// (zpoolprops(7), "User Properties"; `spa_sync_props()` of OpenZFS
        /// 2.4.5 writes those given to `zpool_create()` in the transaction
        /// that creates the pool).
        ///
        /// A pool's user property given among its own properties at its
        /// creation -- the mark atomos begins a pool with -- is read back of
        /// the pool as it was given, and one never given is none; neither is
        /// a property of its root dataset.
        #[test]
        fn a_pool_s_user_property_given_at_its_creation_is_read_back_and_one_not_given_is_none() {
            let Some(zfs) = opened() else { return };
            let text = "zbegun=made zbegun/atomos-headroom=planned";
            let lab = Lab::with(
                &zfs,
                "zbegun",
                (&["a"], false, None),
                &[("atomos:begun", text)],
            );
            let pool = lab.opened();
            assert_eq!(
                pool.user_property("atomos:begun").expect("read"),
                Some(text.to_owned())
            );
            assert_eq!(pool.user_property("atomos:never").expect("read"), None);
            let root = zfs.dataset(&lab.pool).expect("the root");
            assert_eq!(root.user_property("atomos:begun").expect("read"), None);
        }

        /// Verifies: REQ-ZFS-13. Technique: scenario, partition. Oracle:
        /// specification (`zfs_iter_filesystems_v2()` lists a dataset's
        /// children, `libzfs_iter.c` of OpenZFS 2.4.5).
        ///
        /// What a hub's endpoint finds a machine's datasets and their
        /// generations by: the datasets right below one, each by its whole
        /// name, sorted by it -- one made after another listed before it --
        /// a dataset deeper down and a snapshot not among them; none below
        /// a dataset without children; a dataset that is not there refused
        /// by the library, which says so.
        #[test]
        fn the_datasets_right_below_one_are_listed_by_name_and_nothing_deeper() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zchild", &["a"], false, None);
            let parent = lab.made("parent", false);
            let second = lab.made("parent/second", false);
            let first = lab.made("parent/first", false);
            let deeper = lab.made("parent/first/deeper", false);
            let snapshot = first.snapshot("atomos-1").expect("a name");
            zfs.snapshot(std::slice::from_ref(&snapshot), &[])
                .expect("snapshotted");
            assert_eq!(
                zfs.children(&parent).expect("listed"),
                [first.clone(), second]
            );
            assert_eq!(
                zfs.children(&first).expect("listed"),
                std::slice::from_ref(&deeper)
            );
            assert_eq!(
                zfs.children(&deeper).expect("listed"),
                Vec::<Dataset>::new()
            );
            let absent = zfs.children(&lab.dataset("absent"));
            assert!(matches!(absent, Err(Error::Library { .. })), "{absent:?}");
        }

        /// Verifies: REQ-ZFS-13, REQ-ZFS-15. Technique: scenario. Oracle: observation.
        ///
        /// The backup's chain on a real pool (roadmap M10.24, M19.56): an encrypted
        /// dataset snapshotted with a user property and bookmarked; its first
        /// snapshot sent raw whole, its second raw from the first's bookmark after
        /// the sender destroyed that snapshot; both received without force; the
        /// receiver's snapshots of the sender's GUIDs, its key never loaded,
        /// and the sender's own key opening it. The listing carries each
        /// snapshot's `atomos:generation`: the sender's, set with each
        /// snapshot; the receiver's, received onto the copy itself
        /// (`lzc_receive()`'s received properties) and so inherited by every
        /// snapshot, until a received snapshot's own is set on it.
        #[test]
        fn a_raw_incremental_from_a_bookmark_is_received_and_its_key_stays_unloaded() {
            let Some(zfs) = opened() else { return };
            let mut lab = Lab::new(&zfs, "zsend", &["a"], false, None);
            let generation = UserProperty::new("atomos:generation").expect("a property");
            let source = lab.made("source", true);
            let at = lab.mounted(&source);
            written(&at.join("one"), 4 << 20);
            let first = source.snapshot("atomos-1").expect("a name");
            zfs.snapshot(std::slice::from_ref(&first), &[(&generation, "0.1")])
                .expect("snapshotted");
            let mark = zfs.bookmark(&first, "atomos-1").expect("bookmarked");
            written(&at.join("two"), 4 << 20);
            let second = source.snapshot("atomos-2").expect("a name");
            zfs.snapshot(std::slice::from_ref(&second), &[(&generation, "0.2")])
                .expect("snapshotted");
            lab.unmounted();
            assert_eq!(generations(&zfs, &source), [named("0.1"), named("0.2")]);
            let whole = lab.sent(&Stream::Whole(first.clone()), "whole");
            zfs.destroy_snapshot(&first)
                .expect("the sender thins its first");
            let marked = zfs.bookmarks(&source).expect("the bookmarks");
            assert_eq!(marked.len(), 1);
            assert_eq!(mark.short(), marked[0].short);
            let incremental = lab.sent(
                &Stream::Incremental {
                    from: mark,
                    to: second.clone(),
                },
                "incremental",
            );
            let target = lab.dataset("target");
            lab.received(
                &whole,
                &target.snapshot("atomos-1").expect("a name"),
                &[(&generation, "0.1")],
            )
            .expect("the whole stream received");
            lab.received(
                &incremental,
                &target.snapshot("atomos-2").expect("a name"),
                &[(&generation, "0.2")],
            )
            .expect("the incremental received");
            let sent_second = guids(&zfs, &source);
            assert_eq!(guids(&zfs, &target), vec![marked[0].guid, sent_second[0]]);
            assert_eq!(
                generations(&zfs, &target),
                [named("0.2"), named("0.2")],
                "the received generation is the copy's own, which each snapshot inherits"
            );
            zfs.snapshot_dataset(&target.snapshot("atomos-1").expect("a name"))
                .and_then(|kept| kept.set("atomos:generation", "0.1"))
                .expect("a received snapshot's own generation set");
            assert_eq!(generations(&zfs, &target), [named("0.1"), named("0.2")]);
            let received = zfs.dataset(target.as_str()).expect("the target");
            assert_eq!(
                received.property(Property::KeyStatus).as_deref(),
                Some("unavailable")
            );
            assert_eq!(
                received
                    .user_property("atomos:generation")
                    .expect("read")
                    .as_deref(),
                Some("0.2")
            );
            let own = zfs
                .snapshot_dataset(&second)
                .expect("the source's snapshot");
            assert_eq!(
                own.user_property("atomos:generation")
                    .expect("read")
                    .as_deref(),
                Some("0.2")
            );
            received_as_sent(&zfs, &source, &target, sent_second[0]);
            zfs.load_key(target.as_str(), &KEY)
                .expect("the sender's key opens the copy");
            let opened = zfs.dataset(target.as_str()).expect("the target, again");
            assert_eq!(
                opened.property(Property::KeyStatus).as_deref(),
                Some("available")
            );
        }

        /// Verifies: REQ-ZFS-14, REQ-ZFS-16. Technique: state-transition. Oracle: observation.
        ///
        /// A snapshot held, lasting and while a [`crate::Held`] lives: refused
        /// destroy while held (`EBUSY`), destroyed once let go -- the hold of a
        /// send let go the moment its descriptor closes; a bookmark destroyed
        /// alone. A hold that is let go twice, and a hold of a snapshot that is
        /// not there, are refused (`ENOENT`), though the kernel answers both with
        /// nought and names them only in their failures.
        #[test]
        fn a_held_snapshot_is_not_destroyed_until_its_hold_is_let_go() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zhold", &["a"], false, None);
            let dataset = lab.made("kept", false);
            let snapshot = dataset.snapshot("atomos-1").expect("a name");
            zfs.snapshot(std::slice::from_ref(&snapshot), &[])
                .expect("snapshotted");
            let mark = zfs.bookmark(&snapshot, "atomos-1").expect("bookmarked");
            let newest = HoldTag::new("atomos-newest").expect("a tag");
            zfs.hold(&snapshot, &newest).expect("held");
            let tags: Vec<String> = zfs
                .holds(&snapshot)
                .expect("holds")
                .into_iter()
                .map(|hold| hold.tag)
                .collect();
            assert_eq!(tags, ["atomos-newest"]);
            assert_eq!(kernel(zfs.destroy_snapshot(&snapshot)), BUSY);
            zfs.release(&snapshot, &newest).expect("let go");
            assert_eq!(kernel(zfs.release(&snapshot, &newest)), GONE);
            let missing = dataset.snapshot("atomos-0").expect("a name");
            assert_eq!(kernel(zfs.hold(&missing, &newest)), GONE);
            let sending = HoldTag::new("atomos-send-1").expect("a tag");
            let held = zfs
                .hold_while(&snapshot, &sending)
                .expect("held while sent");
            assert_eq!((held.snapshot(), held.tag()), (&snapshot, &sending));
            assert_eq!(zfs.holds(&snapshot).expect("holds").len(), 1);
            assert_eq!(kernel(zfs.destroy_snapshot(&snapshot)), BUSY);
            drop(held);
            assert_eq!(zfs.holds(&snapshot).expect("holds"), []);
            zfs.destroy_snapshot(&snapshot)
                .expect("destroyed once let go");
            assert_eq!(guids(&zfs, &dataset), Vec::<u64>::new());
            zfs.destroy_bookmark(&mark).expect("the bookmark destroyed");
            assert_eq!(zfs.bookmarks(&dataset).expect("bookmarks"), []);
        }

        /// Verifies: REQ-ZFS-15. Technique: partition. Oracle: observation.
        ///
        /// A receive is never forced (roadmap M10.8: "never receives with -F"):
        /// an incremental over a copy written to since its newest snapshot is
        /// refused (`ETXTBSY`), and over one with a newer snapshot of its own as
        /// well -- nothing of the copy rolled back or destroyed either time; a
        /// whole stream into a dataset that exists is refused. The copy that
        /// diverged is then set aside by a rename, its writes kept, and the
        /// incremental received anew as a clone of the snapshot both share
        /// (roadmap M19.57: `copies`' plan for a copy that diverged).
        #[test]
        fn a_receive_over_a_changed_copy_is_refused_and_rolls_nothing_back() {
            let Some(zfs) = opened() else { return };
            let mut lab = Lab::new(&zfs, "zforce", &["a"], false, None);
            let source = lab.made("source", false);
            let first = source.snapshot("atomos-1").expect("a name");
            zfs.snapshot(std::slice::from_ref(&first), &[])
                .expect("snapshotted");
            let mark = zfs.bookmark(&first, "atomos-1").expect("bookmarked");
            let at = lab.mounted(&source);
            written(&at.join("more"), 1 << 20);
            lab.unmounted();
            let second = source.snapshot("atomos-2").expect("a name");
            zfs.snapshot(std::slice::from_ref(&second), &[])
                .expect("snapshotted");
            let whole = lab.sent(&Stream::Whole(first.clone()), "whole");
            let incremental = lab.sent(
                &Stream::Incremental {
                    from: mark,
                    to: second,
                },
                "incremental",
            );
            let copy = lab.dataset("copy");
            let copied = copy.snapshot("atomos-1").expect("a name");
            lab.received(&whole, &copied, &[]).expect("received whole");
            assert!(
                lab.received(&whole, &copy.snapshot("again").expect("a name"), &[])
                    .is_err()
            );
            let at = lab.mounted(&copy);
            written(&at.join("changed"), 1 << 20);
            lab.unmounted();
            let next = copy.snapshot("atomos-2").expect("a name");
            assert_eq!(kernel(lab.received(&incremental, &next, &[])), CHANGED);
            assert_eq!(guids(&zfs, &copy).len(), 1);
            let own = copy.snapshot("own").expect("a name");
            zfs.snapshot(std::slice::from_ref(&own), &[])
                .expect("snapshotted");
            assert_eq!(kernel(lab.received(&incremental, &next, &[])), CHANGED);
            let names: Vec<String> = zfs
                .snapshots(&copy)
                .expect("the snapshots")
                .into_iter()
                .map(|listed| listed.snapshot.short().to_owned())
                .collect();
            assert_eq!(names, ["atomos-1", "own"]);
            let aside = lab.dataset("copy-aside");
            zfs.rename(&copy, &aside).expect("set aside");
            let stream = File::open(&incremental).expect("the stream");
            zfs.receive_clone(
                &next,
                &aside.snapshot("atomos-1").expect("a name"),
                &[],
                stream.as_fd(),
            )
            .expect("received anew as a clone of the snapshot both share");
            assert_eq!(guids(&zfs, &copy), guids(&zfs, &source)[1..]);
            let at = lab.mounted(&aside);
            assert!(at.join("changed").exists(), "the copy's own writes kept");
            lab.unmounted();
        }

        /// Verifies: REQ-ZFS-15, REQ-BACKUP-184, REQ-BACKUP-185. Technique:
        /// state-transition, fault-injection. Oracle: observation.
        ///
        /// A raw stream of an encrypted dataset cut short (roadmap M10.24,
        /// M10.40): received on the hub's path ([`Zfs::receive`]) it leaves
        /// nothing; received on the inter-site path ([`Zfs::receive_resumable`])
        /// it leaves a token, which the copy reads into the remainder it asks
        /// ([`Zfs::remainder`]) -- the snapshot and the GUID it was sent as, no
        /// start. A remainder naming a snapshot of another dataset, a GUID the
        /// snapshot does not have or a start the sender holds no bookmark of is
        /// refused before the kernel is asked, nothing written; from the copy's
        /// own the sender serving its source resumes the send, raw by its own
        /// flags: received after it, the copy's snapshot of the source's GUID,
        /// still encrypted under a key never loaded, and no remainder left.
        #[test]
        fn a_stream_cut_short_is_kept_only_on_the_inter_site_path_and_resumed_from_its_token() {
            let Some(zfs) = opened() else { return };
            let mut lab = Lab::new(&zfs, "zresume", &["a"], false, None);
            let source = lab.made("source", true);
            assert_eq!(
                zfs.remainder(&source).expect("read"),
                None,
                "no remainder where no receive was cut short"
            );
            let at = lab.mounted(&source);
            written(&at.join("data"), 8 << 20);
            lab.unmounted();
            let first = source.snapshot("atomos-1").expect("a name");
            zfs.snapshot(std::slice::from_ref(&first), &[])
                .expect("snapshotted");
            let whole = lab.sent(&Stream::Whole(first.clone()), "whole");
            let length = std::fs::metadata(&whole).expect("the stream").len();
            let cut = lab.directory.path().join("cut");
            let mut half = std::io::Read::take(File::open(&whole).expect("the stream"), length / 2);
            std::io::copy(&mut half, &mut File::create(&cut).expect("a file")).expect("copied");
            let hub = lab.dataset("hub");
            let pulled = hub.snapshot("atomos-1").expect("a name");
            assert!(lab.received(&cut, &pulled, &[]).is_err());
            assert!(
                zfs.dataset(hub.as_str()).is_err(),
                "nothing kept of a stream cut short on the hub's path"
            );
            let path = InterSite::between("site-a", "site-b").expect("two sites");
            let copy = lab.dataset("copy");
            let into = copy.snapshot("atomos-1").expect("a name");
            let stream = File::open(&cut).expect("the cut stream");
            assert!(
                zfs.receive_resumable(&path, &into, &[], stream.as_fd())
                    .is_err()
            );
            let remainder = zfs
                .remainder(&copy)
                .expect("the copy's own token read")
                .expect("a remainder");
            let sent = guids(&zfs, &source);
            assert_eq!(
                (
                    remainder.snapshot(),
                    remainder.to_guid(),
                    remainder.from_guid()
                ),
                (&first, sent[0], None)
            );
            let rest = lab.directory.path().join("rest");
            let to = File::create(&rest).expect("a file");
            let resumed = |scope: &Dataset, remainder: &Remainder| {
                zfs.send_resumed(&path, scope, remainder, to.as_fd())
            };
            let (object, offset) = (remainder.object(), remainder.offset());
            let other_guid = sent[0].wrapping_add(1).max(1);
            let elsewhere = lab.dataset("elsewhere");
            assert!(matches!(
                resumed(&elsewhere, &remainder),
                Err(Error::Scope(OutOfScope::Elsewhere { .. }))
            ));
            let misnamed = Remainder::new(first.as_str(), other_guid, None, object, offset)
                .expect("a remainder");
            assert!(matches!(
                resumed(&source, &misnamed),
                Err(Error::Scope(OutOfScope::Guid { .. }))
            ));
            let unmarked =
                Remainder::new(first.as_str(), sent[0], Some(other_guid), object, offset)
                    .expect("a remainder");
            assert!(matches!(
                resumed(&source, &unmarked),
                Err(Error::Unmarked { guid, .. }) if guid == other_guid
            ));
            assert_eq!(
                std::fs::metadata(&rest).expect("the rest").len(),
                0,
                "nothing sent for a remainder refused"
            );
            resumed(&source, &remainder).expect("resumed");
            let stream = File::open(&rest).expect("the rest");
            zfs.receive_resumable(&path, &into, &[], stream.as_fd())
                .expect("received to its end");
            assert_eq!(guids(&zfs, &copy), sent);
            let received = zfs.dataset(copy.as_str()).expect("the copy");
            assert_eq!(
                (
                    received.property(Property::Encryption).as_deref(),
                    received.property(Property::KeyStatus).as_deref()
                ),
                (Some("aes-256-gcm"), Some("unavailable")),
                "received raw, its key never loaded"
            );
            assert_eq!(zfs.remainder(&copy).expect("read"), None);
        }

        /// Verifies: REQ-ZFS-17. Technique: partition. Oracle: observation.
        ///
        /// The endpoint's set (M10.24: `hold,release,send:encrypted`) granted to an
        /// account on a dataset and on those below it, read back from the kernel
        /// as it was meant; a narrower grant after it, which ZFS adds to what is
        /// there, refused as not what ZFS holds; the grant then taken away and
        /// read back gone, taken away once more with nothing to take, and refused
        /// on a dataset that is not there.
        #[test]
        fn a_grant_is_set_and_read_back_as_it_was_meant() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zallow", &["a"], false, None);
            let dataset = lab.made("served", true);
            let sends = Permissions::of(&[
                Permission::Hold,
                Permission::Release,
                Permission::SendEncrypted,
            ]);
            let grant = Grant::new(4242, Scope::Both, sends).expect("a grant");
            zfs.allow(&dataset, &grant).expect("granted and read back");
            let granted = zfs.granted(&dataset).expect("the grants");
            let marks: Vec<char> = granted
                .iter()
                .filter(|entry| entry.on == dataset.as_str() && entry.who == Who::User(4242))
                .map(|entry| entry.mark)
                .collect();
            assert_eq!(marks.len(), 2);
            assert!(marks.contains(&'l') && marks.contains(&'d'));
            let narrower = Grant::new(4242, Scope::Local, Permissions::of(&[Permission::Hold]))
                .expect("a grant");
            assert!(matches!(
                zfs.allow(&dataset, &narrower),
                Err(Error::Granted { permissions, .. }) if permissions == "hold"
            ));
            zfs.unallow(&dataset, &grant)
                .expect("taken away and read back");
            assert!(
                zfs.granted(&dataset)
                    .expect("the grants")
                    .iter()
                    .all(|entry| entry.on != dataset.as_str() || entry.who != Who::User(4242)),
                "nothing of the user's is held on the dataset any more"
            );
            zfs.unallow(&dataset, &grant)
                .expect("taking away what is not held takes nothing and is done");
            let missing = lab.dataset("missing");
            assert!(matches!(
                zfs.unallow(&missing, &grant),
                Err(Error::Library { .. })
            ));
        }

        /// Verifies: REQ-ZFS-7. Technique: state-transition. Oracle:
        /// specification (`lzc_unload_key()`, `<libzfs_core.h>`; the
        /// kernel's `spa_keystore_unload_wkey()`).
        ///
        /// A dataset's key, loaded as it was made: refused let go while the
        /// dataset is mounted (`EBUSY`), let go once it is not -- its key
        /// then unavailable -- refused let go a second time, no key loaded
        /// (`EACCES`), and loaded again by the same key.
        #[test]
        fn a_key_is_let_go_of_only_once_nothing_of_it_is_mounted() {
            let Some(zfs) = opened() else { return };
            let mut lab = Lab::new(&zfs, "zunload", &["a"], false, None);
            let dataset = lab.made("sealed", true);
            let status = || {
                zfs.dataset(dataset.as_str())
                    .expect("the dataset")
                    .property(Property::KeyStatus)
            };
            assert_eq!(status().as_deref(), Some("available"));
            lab.mounted(&dataset);
            assert_eq!(kernel(zfs.unload_key(dataset.as_str())), BUSY);
            lab.unmounted();
            zfs.unload_key(dataset.as_str()).expect("let go of");
            assert_eq!(status().as_deref(), Some("unavailable"));
            assert_eq!(kernel(zfs.unload_key(dataset.as_str())), DENIED);
            zfs.load_key(dataset.as_str(), &KEY).expect("loaded again");
            assert_eq!(status().as_deref(), Some("available"));
            assert!(matches!(zfs.unload_key("a\0b"), Err(Error::Nul(_))));
        }

        /// Verifies: REQ-ZFS-16. Technique: partition. Oracle: specification.
        ///
        /// A reservation beyond the room a pool has is refused by the kernel for
        /// room -- told apart as [`Error::Room`], the refusal deferred frees also
        /// give (`dsl_pool_unreserved_space()`, `dsl_pool.c`) -- and
        /// [`Zfs::settled`] asks it once more after the pool synced, and no more,
        /// giving the refusal back; one within the room is taken at the first
        /// ask (the coordinator's addendum of 2026-12-25: foldp's finding). The
        /// refusal deferred frees alone give is not made here: data written under
        /// the normal slop policy stops below what the reservation's extra-reserved
        /// check allows, so only overwrites of a nearly full pool reach it, as
        /// timing has it; the decision around the sync is held by
        /// `snapshots::tests::a_refusal_for_room_is_asked_once_more_after_a_sync_and_never_in_a_loop`.
        #[test]
        fn a_reservation_beyond_a_pool_s_room_is_refused_for_room_and_asked_once_more_only() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zroom", &["a"], false, None);
            let reserved = lab.made("reserved", false);
            let pool = lab.pool.clone();
            let reserve = |size: u64| {
                let asked = std::cell::RefCell::new(Vec::new());
                let settled = zfs.settled(&pool, || {
                    let set = zfs
                        .dataset(reserved.as_str())
                        .and_then(|dataset| dataset.set("reservation", &size.to_string()));
                    asked
                        .borrow_mut()
                        .push(matches!(set, Err(Error::Room { .. })));
                    set
                });
                (settled, asked.into_inner())
            };
            let (settled, asked) = reserve(FILE * 2);
            assert!(
                matches!(settled, Err(Error::Room { .. })),
                "refused for room: {settled:?}"
            );
            assert_eq!(asked, [true, true], "asked once more, and no more");
            let (settled, asked) = reserve(FILE / 16);
            assert!(settled.is_ok(), "taken: {settled:?}");
            assert_eq!(asked, [false], "taken at the first ask");
        }

        /// Verifies: REQ-ZFS-18. Technique: state-transition. Oracle: specification.
        ///
        /// A pool's members as zpool-attach(8), zpool-offline(8), zpool-detach(8)
        /// and zpool-replace(8) of OpenZFS 2.4.5 describe them: a member attached
        /// makes a mirror, which resilvers; one taken offline leaves the pool
        /// degraded and comes back online; one detached leaves the other alone; a
        /// member replaced is gone once the new one resilvered; a spare that takes
        /// a member's place becomes a member when the member is detached; an
        /// attach to no member is refused.
        #[test]
        fn a_member_is_attached_taken_offline_brought_back_detached_and_replaced() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zmember", &["a"], false, Some("s"));
            let (a, b, c, s) = (lab.file("a"), lab.file("b"), lab.file("c"), lab.file("s"));
            for file in ["b", "c"] {
                File::create(lab.directory.path().join(file))
                    .and_then(|made| made.set_len(FILE))
                    .expect("a member's file");
            }
            let pool = lab.opened();
            let top = |pool: &crate::pool::Pool<'_>| {
                pool.state().expect("the state").root.children[0].clone()
            };
            pool.attached(&a, &b, &tree(&b), false).expect("attached");
            pool.resilvered().expect("resilvered");
            let mirror = top(&pool);
            assert_eq!(mirror.kind, "mirror");
            assert_eq!(
                leaves(&mirror),
                [(a.clone(), Health::Online), (b.clone(), Health::Online)]
            );
            pool.offline(&b, Offline::Lasting).expect("offline");
            assert_eq!(leaves(&top(&pool))[1], (b.clone(), Health::Offline));
            assert_eq!(top(&pool).health, Health::Degraded);
            assert!(pool.online(&b).expect("online").writable());
            pool.resilvered().expect("resilvered");
            assert_eq!(top(&pool).health, Health::Online);
            pool.detach(&b).expect("detached");
            assert_eq!(leaves(&top(&pool)), [(a.clone(), Health::Online)]);
            pool.attached(&a, &c, &tree(&c), true).expect("replaced");
            pool.resilvered().expect("resilvered");
            assert_eq!(leaves(&top(&pool)), [(c.clone(), Health::Online)]);
            pool.attached(&c, &s, &tree(&s), true)
                .expect("the spare took over");
            pool.resilvered().expect("resilvered");
            assert_eq!(top(&pool).kind, "spare");
            pool.detach(&c).expect("the member detached");
            assert_eq!(leaves(&top(&pool)), [(s.clone(), Health::Online)]);
            assert!(matches!(
                pool.attach("/no/such/member", &b),
                Err(Error::Library { .. })
            ));
            drop(pool);
        }

        /// Verifies: REQ-ZFS-18. Technique: partition. Oracle: observation.
        ///
        /// A device in use refused before it is attached, and before it takes a
        /// member's place, by what holds it -- a member of a pool exported, as its
        /// labels say, and a device carrying an ext4 superblock's magic, as
        /// its signature says (the machine's image holds no `mkfs.ext4`; the
        /// signature is what the reader holds, as `atomos-pools-model`'s
        /// test on a real disk writes it) -- each left byte for byte as it
        /// was, and the pool
        /// with its one member still; a device that is not there refused as
        /// unread.
        #[test]
        fn a_device_in_use_is_refused_before_it_is_attached_and_left_as_it_was() {
            let Some(zfs) = opened() else { return };
            let lab = Lab::new(&zfs, "zinuse", &["a"], false, None);
            let mut old = Lab::new(&zfs, "zold", &["o"], false, None);
            old.exported();
            let member = old.file("o");
            let ext4 = lab.file("e");
            let superblock = File::create(&ext4).expect("a file for the file system");
            superblock.set_len(64 << 20).expect("its size");
            superblock
                .write_all_at(&[0x53, 0xef], 1080)
                .expect("an ext4 superblock's magic");
            drop(superblock);
            let pool = lab.opened();
            let a = lab.file("a");
            for (device, holds) in [
                (
                    &member,
                    format!("a member of the exported pool {}", old.pool),
                ),
                (&ext4, "an ext2, ext3 or ext4 file system".to_owned()),
            ] {
                let before = digest(device);
                for refused in [pool.attach(&a, device), pool.replace(&a, device)] {
                    assert!(
                        matches!(&refused, Err(Error::InUse { device: named, holds: held }) if named == device && *held == holds),
                        "{device}: {refused:?}"
                    );
                }
                assert_eq!(digest(device), before, "{device} was written to");
            }
            let none = lab.file("none");
            assert!(matches!(
                pool.attach(&a, &none),
                Err(Error::Unreadable { device, .. }) if device == none
            ));
            let top = pool.state().expect("the state").root.children[0].clone();
            assert_eq!(leaves(&top), [(a, Health::Online)]);
            drop(pool);
        }

        /// The file `path`'s bytes, hashed: what tells whether anything wrote to
        /// it.
        fn digest(path: &str) -> u64 {
            let mut file = File::open(path).expect("the device's file");
            let mut hasher = DefaultHasher::new();
            let mut block = vec![0; 1 << 20];
            loop {
                let read = file.read(&mut block).expect("the device's file read");
                if read == 0 {
                    return hasher.finish();
                }
                hasher.write(&block[..read]);
            }
        }

        /// The tree a file member is attached as.
        fn tree(path: &str) -> NvList {
            NvList::new()
                .with(vdev::TYPE, Value::String(vdev::ROOT.to_owned()))
                .with(vdev::CHILDREN, Value::NvListArray(vec![file_leaf(path)]))
        }
    }
}
