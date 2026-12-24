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

#![deny(unsafe_code)]

mod codes;
pub mod dataset;
mod error;
pub mod pool;
mod raw;

use std::ffi::CString;

use atomos_zfs_model::nvlist::{self, NvList, Value};
use atomos_zfs_model::pin;
use atomos_zfs_model::state::{self, PoolState};
use atomos_zfs_model::vdev::Tree;

pub use error::{Error, KernelCode, LibraryCode};

/// Where the kernel's module says its release, as `2.4.5-1`.
const MODULE_VERSION: &str = "/sys/module/zfs/version";

/// OpenZFS's libraries, open: libzfs and `libzfs_core`, of the pinned
/// release, beside a kernel module of the same.
#[derive(Debug)]
pub struct Zfs {
    /// libzfs.
    library: raw::Library,
    /// `libzfs_core`.
    core: raw::Core,
}

/// How long a raw wrapping key is, in bytes: `WRAPPING_KEY_LEN`
/// (`<sys/dsl_crypt.h>`, OpenZFS 2.4.5), which the kernel holds a key to.
pub const WRAPPING_KEY: usize = 32;

/// The encryption a dataset is made with: of ZFS's (`enum zio_encrypt`,
/// `<sys/fs/zfs.h>`, OpenZFS 2.4.5), the one `encryption=on` means, and
/// the one atomos makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(alias = "zio_encrypt")]
pub enum Encryption {
    /// `aes-256-gcm`, `ZIO_CRYPT_AES_256_GCM`.
    Aes256Gcm,
}

impl Encryption {
    /// The encryption ZFS names `word`, as a property's value; none for one
    /// atomos does not make.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        (word == "aes-256-gcm").then_some(Self::Aes256Gcm)
    }

    /// Its number in `enum zio_encrypt`.
    fn index(self) -> u64 {
        match self {
            Self::Aes256Gcm => u64::from(raw::ffi::ZIO_CRYPT_AES_256_GCM),
        }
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
    /// The libraries opened (`libzfs_init()`, `libzfs_core_init()`, in
    /// `<libzfs.h>` and `<libzfs_core.h>`, OpenZFS 2.4.5), once the kernel's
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
    #[doc(alias = "libzfs_core_init")]
    #[doc(alias = "zfs_version_userland")]
    pub fn open() -> Result<Self, Error> {
        let module = std::fs::read_to_string(MODULE_VERSION).map_err(|error| {
            Error::Unreachable(format!(
                "its kernel module is not loaded ({MODULE_VERSION}: {})",
                atomos_error::said(&error)
            ))
        })?;
        let module = module.trim();
        if !pin::holds(module) {
            return Err(Error::Release {
                what: "kernel module",
                said: module.to_owned(),
            });
        }
        let userland = raw::version_userland();
        if !pin::holds(&userland) {
            return Err(Error::Release {
                what: "library",
                said: userland,
            });
        }
        let library = raw::Library::init().ok_or_else(|| {
            Error::Unreachable(format!(
                "libzfs could not open /dev/zfs ({})",
                atomos_error::said(&std::io::Error::last_os_error())
            ))
        })?;
        let core = raw::Core::init().map_err(|error| {
            Error::Unreachable(format!(
                "libzfs_core could not open /dev/zfs ({})",
                atomos_error::said(&std::io::Error::from_raw_os_error(error))
            ))
        })?;
        Ok(Self { library, core })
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
    /// (`zpool_create()`, `<libzfs.h>`). Never forced: a device that holds
    /// anything is refused by libzfs, as `zpool create` without `-f`.
    /// Every feature the kernel module loaded supports is enabled, as
    /// `zpool create` enables them -- libzfs itself enables none, and a
    /// pool without them refuses even lz4 -- but one `properties` names,
    /// which is as it says, as `zpool create -o feature@<name>=` has it.
    ///
    /// # Errors
    ///
    /// [`Error::Library`], with libzfs's reason; [`Error::Nul`]; a list
    /// that cannot be handed over.
    #[doc(alias = "zpool_create")]
    pub fn create(
        &self,
        name: &str,
        tree: &Tree,
        properties: &[(&str, &str)],
        root: &[(&str, &str)],
    ) -> Result<(), Error> {
        let named = c_string(name)?;
        let tree = list(&tree.nvroot())?;
        let features: Vec<String> = self
            .library
            .features()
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

    /// The pools of the GUID `guid` whose labels the devices `devices`
    /// carry, and no other device's (`zpool_search_import()` with
    /// `libzfs_config_ops`, `<libzutil.h>`): each pool found, with its
    /// configuration and the state it would be imported in. No device is
    /// no search -- the library would read every device in `/dev` -- and
    /// finds none.
    ///
    /// # Errors
    ///
    /// [`Error::Kernel`], with the errno of a device the search could not
    /// read; [`Error::Library`]; [`Error::Nul`]; a list that cannot be
    /// read.
    #[doc(alias = "zpool_search_import")]
    pub fn search(&self, devices: &[&str], guid: u64) -> Result<Vec<Found>, Error> {
        if devices.is_empty() {
            return Ok(Vec::new());
        }
        let devices: Vec<CString> = devices
            .iter()
            .map(|one| c_string(one))
            .collect::<Result<_, _>>()?;
        let doing = || format!("looking for the pool {guid} on its devices");
        let packed = self
            .library
            .search(&devices, guid)
            .map_err(|errno| match errno {
                0 => self.refused(doing()),
                errno => Error::Kernel {
                    doing: doing(),
                    code: KernelCode(errno),
                },
            })?;
        let found = nvlist::read(&packed)?;
        found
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
            .collect()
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
        Ok(self.core.exists(&c_string(name)?))
    }

    /// The filesystem `name` made, never mounted (`lzc_create()`,
    /// `<libzfs_core.h>`): where `key` is given, its own encryption root,
    /// of the encryption `key.0`, wrapped by the raw key `key.1`, handed
    /// over from memory -- `keyformat=raw`, `keylocation=prompt`, and no
    /// file ever holds the key. The kernel reads the encryption and the
    /// key's format as the numbers of its own enumerations
    /// (`dsl_crypto_params_create_nvlist()`, `module/zfs/dsl_crypt.c`), and
    /// they are handed as those.
    ///
    /// # Errors
    ///
    /// [`Error::KeyLength`] for a key that is not [`WRAPPING_KEY`] bytes;
    /// [`Error::Kernel`], with the kernel's reason; [`Error::Nul`]; a list
    /// that cannot be handed over.
    #[doc(alias = "lzc_create")]
    pub fn make(&self, name: &str, key: Option<(Encryption, &[u8])>) -> Result<(), Error> {
        let named = c_string(name)?;
        let properties = match key {
            Some((_, wrapping)) if wrapping.len() != WRAPPING_KEY => {
                return Err(Error::KeyLength(wrapping.len()));
            }
            Some((encryption, _)) => NvList::new()
                .with("encryption", Value::Uint64(encryption.index()))
                .with(
                    "keyformat",
                    Value::Uint64(u64::from(raw::ffi::ZFS_KEYFORMAT_RAW)),
                )
                .with("keylocation", Value::String("prompt".to_owned())),
            None => NvList::new(),
        };
        let properties = list(&properties)?;
        match self
            .core
            .create(&named, &properties, key.map(|(_, wrapping)| wrapping))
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
        match self.core.load_key(&c_string(name)?, key) {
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

    use super::{Encryption, Error, c_string, list, strings};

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
        // libnvpair packs into the size nvlist_size answers, which counts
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

    /// Verifies: REQ-ZFS-7. Technique: equivalence partitioning of an
    /// encryption's name. Oracle: `enum zio_encrypt` of 2.4.5's
    /// `<sys/fs/zfs.h>`, where AES-256-GCM is the ninth.
    #[test]
    fn the_one_encryption_made_is_named_and_numbered_as_zfs_has_it() {
        assert_eq!(
            Encryption::named("aes-256-gcm"),
            Some(Encryption::Aes256Gcm)
        );
        assert_eq!(Encryption::named("aes-128-ccm"), None);
        assert_eq!(Encryption::named("on"), None);
        assert_eq!(Encryption::Aes256Gcm.index(), 8);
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
    /// generated file. Oracle: `bindings.list`, the allowlist `generate.sh`
    /// hands bindgen (§3: the binding is generated, never written by hand).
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
        use super::raw::{Core, DatasetHandle, Library, List, PoolHandle};
        <Library as OneIfNotSend<_>>::named();
        <Library as OneIfNotSync<_>>::named();
        <Core as OneIfNotSend<_>>::named();
        <Core as OneIfNotSync<_>>::named();
        <List as OneIfNotSend<_>>::named();
        <List as OneIfNotSync<_>>::named();
        <PoolHandle<'static> as OneIfNotSend<_>>::named();
        <PoolHandle<'static> as OneIfNotSync<_>>::named();
        <DatasetHandle<'static> as OneIfNotSend<_>>::named();
        <DatasetHandle<'static> as OneIfNotSync<_>>::named();
    }
}
