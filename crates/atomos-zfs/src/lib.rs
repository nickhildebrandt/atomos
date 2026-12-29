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
//!   and imported; datasets made, their keys loaded from memory.
//! - [`pool`]: an imported pool -- its state, the one reading every reader
//!   takes ([`atomos_zfs_model::state`]), its status, its properties, its
//!   scrub and trim, its history, its export.
//! - [`dataset`]: a dataset's properties.
//!
//! **What is not offered, by construction** (the owner's rule for every
//! binding: what is insecure is not in it): no forced import, no forced
//! export, no receive that rolls back, no channel program
//! (`lzc_channel_program` is not in the binding), no key read from a file
//! -- a key is handed over from memory -- and no batch of snapshots
//! destroyed as one, which OpenZFS 2.4.5 does not keep atomic
//! (zfsbinding's report, §2.4).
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
mod error;
pub mod pool;
mod raw;

use std::ffi::CString;
use std::path::Path;

use atomos_zfs_model::encryption::Encryption;
use atomos_zfs_model::made::Made;
use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::pin;
use atomos_zfs_model::state::{self, PoolState};
use atomos_zfs_model::vdev::{self, Tree};

pub use error::{Error, KernelCode, LibraryCode, SearchCode};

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
        let named = c_string(name)?;
        // The block size on each leaf, as `zpool create -o ashift=` sets it:
        // a value that is no number is left to libzfs, which refuses it.
        let ashift = properties
            .iter()
            .find(|(property, _)| *property == vdev::ASHIFT)
            .and_then(|(_, value)| value.parse().ok());
        let tree = list(&tree.nvroot(ashift))?;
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

    /// The filesystem `name`, opened (`zfs_open()`, `<libzfs.h>`).
    ///
    /// # Errors
    ///
    /// [`Error::Library`] where there is no such filesystem; [`Error::Nul`].
    #[doc(alias = "zfs_open")]
    pub fn dataset(&self, name: &str) -> Result<dataset::Dataset<'_>, Error> {
        let named = c_string(name)?;
        raw::DatasetHandle::open(&self.library, &named)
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
const COMPATIBILITY: &str = "compatibility";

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
    /// binding` hands bindgen (§3: the binding is generated, never written
    /// by hand).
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
    /// (`atomos_sysroot::identified`, what `cargo xtask binding` names the
    /// headers by) and the release atomos builds, links and ships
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
}
