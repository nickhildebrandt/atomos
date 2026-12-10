// SPDX-License-Identifier: Apache-2.0

//! The files a build writes: the system once, in every format the
//! configuration names (Q-085).
//!
//! Everything a machine runs is in the UKI. A disk is the UKI on an ESP, with a
//! partition per pool for a virtual machine, and each disk format is another
//! way of writing that one disk down -- so the disk is laid out once, and every
//! format is written from the same layout. Once the UKI exists the formats do
//! not depend on each other, so each is written on a thread of its own, the UKI
//! itself among them (Q-110).

use std::io::Write as _;

use atomos_config::Config;
use atomos_config::schema::{Artefact, Target};
use atomos_image::disk;
/// What a file is to the formats written with holes in them.
pub use atomos_image::sparse::Sink;
use atomos_image::sparse::{Disk, Stretch};
use openssl::sha::Sha256;

use crate::manifest;
use crate::progress::{self, Progress};

/// Where a build writes what it made.
pub trait Outputs {
    /// An empty file for this format.
    ///
    /// # Errors
    ///
    /// Why there is none.
    fn open(&mut self, artefact: Artefact) -> std::io::Result<Box<dyn Sink + Send>>;
}

/// Why an output could not be written.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No file to write it to.
    #[error("opening the file for the {format} image")]
    Open {
        /// Which format.
        format: &'static str,
        /// What the file said.
        #[source]
        source: std::io::Error,
    },

    /// The disk could not be laid out.
    #[error("laying out the disk")]
    Disk(#[from] disk::Error),

    /// A pool's filesystem could not be made.
    #[error("making the filesystem of the pool {pool}")]
    Pool {
        /// Which pool.
        pool: String,
        /// What the writer said.
        #[source]
        source: atomos_image::btrfs::Error,
    },

    /// An installed machine's disk does not hold what it is to (Q-070).
    #[error("the disk")]
    TooSmall(#[from] disk::TooSmall),

    /// A disk is to be of a pool the configuration does not declare.
    #[error("the configuration declares no pool called {0}")]
    NoPool(String),

    /// One format could not be written.
    #[error("writing the {format} image")]
    Format {
        /// Which format.
        format: &'static str,
        /// What its writer said.
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
}

/// Write the UKI in every format asked for -- an installer medium is not built
/// yet, and is said to be elsewhere -- and answer what each file is.
///
/// Each format is a stage of its own to `progress`, counted from nought in the
/// order the configuration names them, and begins and ends on its own thread.
///
/// # Errors
///
/// [`Error`], naming the format that failed.
pub fn write(
    config: &Config,
    uki: &[u8],
    outputs: &mut dyn Outputs,
    progress: &dyn Progress,
) -> Result<Vec<manifest::Output>, Error> {
    let artefacts: Vec<Artefact> = config
        .artefacts()
        .into_iter()
        .filter(|artefact| *artefact != Artefact::LiveInstaller)
        .collect();
    let mut files = Vec::with_capacity(artefacts.len());
    for artefact in &artefacts {
        let file = outputs.open(*artefact).map_err(|source| Error::Open {
            format: artefact.as_str(),
            source,
        })?;
        files.push((*artefact, file));
    }

    let layout = if artefacts.iter().any(|artefact| artefact.is_disk()) {
        Some(layout(config, uki)?)
    } else {
        None
    };
    let laid = layout.as_ref().map(disk::lay_out).transpose()?;
    let extents = match (&laid, &layout) {
        (Some(laid), Some(layout)) => laid.extents(&layout.data),
        _ => Vec::new(),
    };
    let disk = laid.as_ref().map(|laid| Disk {
        sectors: laid.sectors(),
        extents: &extents,
    });
    let identity = Identity::of(config);

    std::thread::scope(|scope| {
        let writing: Vec<_> = files
            .into_iter()
            .enumerate()
            .map(|(stage, (artefact, mut file))| {
                let disk = disk.as_ref();
                let identity = &identity;
                (
                    artefact,
                    scope.spawn(move || {
                        progress::stage(progress, stage, || {
                            one(artefact, uki, disk, identity, &mut file)
                        })
                    }),
                )
            })
            .collect();
        writing
            .into_iter()
            .map(|(artefact, thread)| {
                thread.join().unwrap_or_else(|_| {
                    Err(Error::Format {
                        format: artefact.as_str(),
                        source: "the thread writing it stopped".into(),
                    })
                })
            })
            .collect()
    })
}

/// The identifiers a disk carries, derived from the configuration rather than
/// drawn: a fresh one per build would make two builds of one machine two
/// different files (§13).
struct Identity {
    /// What the description of a VMDK names its file.
    name: String,
    /// A VHD's identifier.
    vhd: [u8; 16],
    /// A VMDK's content identifier.
    vmdk: u32,
}

impl Identity {
    fn of(config: &Config) -> Self {
        let derived = |role: &str| {
            crate::keys::digest(format!("atomos:{}:{role}", config.name.value).as_bytes())
        };
        let mut vhd = [0u8; 16];
        vhd.copy_from_slice(&derived("vhd")[..16]);
        let vmdk = derived("vmdk");
        Self {
            name: format!("{}.vmdk", config.name.value),
            vhd,
            vmdk: u32::from_le_bytes([vmdk[0], vmdk[1], vmdk[2], vmdk[3]]),
        }
    }
}

/// One format, written and hashed.
fn one(
    artefact: Artefact,
    uki: &[u8],
    disk: Option<&Disk<'_>>,
    identity: &Identity,
    file: &mut Box<dyn Sink + Send>,
) -> Result<manifest::Output, Error> {
    let format = artefact.as_str();
    let failed =
        |source: Box<dyn std::error::Error + Send + Sync>| Error::Format { format, source };
    let (bytes, sha256) = match (artefact, disk) {
        (Artefact::Qcow2, Some(disk)) => {
            let mut out = manifest::Hashing::new(file);
            let packed =
                atomos_image::qcow2::write(disk, &mut out).map_err(|error| failed(error.into()))?;
            (packed.bytes, out.sha256())
        }
        (Artefact::Vmdk, Some(disk)) => {
            let mut out = manifest::Hashing::new(file);
            let bytes = atomos_image::vmdk::write(disk, &identity.name, identity.vmdk, &mut out)
                .map_err(|error| failed(error.into()))?;
            (bytes, out.sha256())
        }
        // Written with holes, so hashed from what the disk is rather than
        // from what was written: the file's hash, which `sha256sum` gives.
        (Artefact::Raw, Some(disk)) => {
            let bytes =
                atomos_image::raw::write(disk, file).map_err(|error| failed(error.into()))?;
            (bytes, digest(disk, &[]))
        }
        (Artefact::Vhd, Some(disk)) => {
            let bytes = atomos_image::vhd::write(disk, identity.vhd, file)
                .map_err(|error| failed(error.into()))?;
            let footer = atomos_image::vhd::footer(bytes - atomos_image::vhd::FOOTER, identity.vhd);
            (bytes, digest(disk, &footer))
        }
        _ => {
            let mut out = manifest::Hashing::new(file);
            out.write_all(uki).map_err(|error| failed(error.into()))?;
            (uki.len() as u64, out.sha256())
        }
    };
    file.flush().map_err(|error| failed(error.into()))?;
    Ok(manifest::Output {
        format,
        bytes,
        sha256,
    })
}

/// The SHA-256 of a disk as a file holds it, and what follows it.
fn digest(disk: &Disk<'_>, after: &[u8]) -> String {
    static ZEROES: [u8; 1 << 16] = [0; 1 << 16];
    let mut hasher = Sha256::new();
    for stretch in disk.stretches() {
        match stretch {
            Stretch::Bytes(bytes) => hasher.update(bytes),
            Stretch::Zeroes(mut left) => {
                while left > 0 {
                    let take = left.min(ZEROES.len() as u64);
                    hasher.update(&ZEROES[..usize::try_from(take).unwrap_or(0)]);
                    left -= take;
                }
            }
        }
    }
    hasher.update(after);
    manifest::hex(&hasher.finish())
}

/// How the disk is laid out: the UKI on the ESP, and for a virtual machine a
/// partition per pool in the order the configuration declares them, each the
/// size `vm.pools` gives it — which the check step has already made sure
/// exists — and each holding the pool's filesystem, made here (Q-114): the
/// pool's name as its label, its subvolumes in the order they are declared. A
/// machine that is not virtual gets the ESP alone: its pools are its real
/// disks, which the installer lays out (Q-085) -- [`installed_disk`].
///
/// The identifiers are **derived from the configuration**, never random: a
/// fresh GUID per build would make two builds of one machine two different
/// disks (§13). The name of the build and what the identifier is for go into a
/// digest, and a partition keeps its identifier for as long as its pool keeps
/// its name -- and a filesystem its UUIDs, a subvolume its own for as long as
/// it keeps its name. Its times are the epoch, as every file in the image has.
fn layout<'a>(config: &Config, uki: &'a [u8]) -> Result<disk::Layout<'a>, Error> {
    let named = Named(config.name.value.clone());
    let sizes = config.vm.as_ref().map(|vm| &vm.value);
    let mut data = Vec::new();
    if config.target_or_default() == Target::Vm {
        for pool in config.storage.iter().flat_map(|storage| &storage.pools) {
            let bytes = sizes
                .and_then(|vm| vm.size(&pool.name.value))
                .map_or(atomos_config::schema::vm::MINIMUM_POOL, |size| {
                    size.value.bytes()
                });
            data.push(pool_partition(config, pool, bytes, &named)?);
        }
    }
    Ok(disk::Layout {
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside: &[],
        data,
        whole: None,
    })
}

/// One disk of an installed machine (V4): its partition table, an ESP with
/// the UKI and `beside` it what the installer writes to every disk's -- the
/// machine's ID and the copy of its settings (Q-130) -- and the partition of
/// the pool called `pool` the disk is of, the rest of the disk, its
/// filesystem atomos's own (Q-118). A disk of `bytes` that does not hold
/// that, with the least a pool is, is refused (Q-070).
///
/// Its identifiers are derived as a virtual machine's disk's are, from the
/// machine -- its name, `machine` -- and the disk's `serial`: never random,
/// and another for every disk of every machine.
///
/// # Errors
///
/// [`Error::TooSmall`], [`Error::NoPool`], or [`Error::Pool`] for a
/// filesystem that cannot be made.
pub fn installed_disk<'a>(
    config: &Config,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    (pool, bytes): (&str, u64),
    (machine, serial): (&str, &str),
) -> Result<disk::Layout<'a>, Error> {
    let declared = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .find(|declared| declared.name.value == pool)
        .ok_or_else(|| Error::NoPool(pool.to_owned()))?;
    let configuration = beside.iter().map(|file| file.contents.len() as u64).sum();
    let least = atomos_config::schema::vm::MINIMUM_POOL;
    disk::fits(bytes, (uki.len() as u64, configuration), least)?;
    // What is left once the tables and the ESP are placed, to a whole
    // mebibyte: the pool's.
    let around = disk::fits(0, (uki.len() as u64, configuration), 0)
        .err()
        .map_or(0, |none| none.needs);
    let rest = (bytes / 512 * 512 - around) / (1 << 20) * (1 << 20);
    let named = Named(format!("{machine}:{serial}"));
    let data = vec![pool_partition(config, declared, rest, &named)?];
    Ok(disk::Layout {
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside,
        data,
        // The backup table at the disk's own last sector, as firmware looks
        // for it there: a real disk is seldom whole mebibytes.
        whole: Some(bytes / 512),
    })
}

/// What a disk's identifiers are derived from: a virtual machine's name, or
/// an installed machine's and its disk's serial.
struct Named(String);

impl Named {
    fn derived(&self, role: &str) -> [u8; 16] {
        let digest = crate::keys::digest(format!("atomos:{}:{role}", self.0).as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes
    }

    /// A UUID made from a name, as RFC 9562 has it: version 8, its variant.
    fn uuid(&self, role: &str) -> [u8; 16] {
        let mut bytes = self.derived(role);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        bytes
    }

    fn guid(&self, role: &str) -> atomos_image::gpt::Guid {
        atomos_image::gpt::Guid::from_bytes(self.derived(role))
    }
}

/// A pool's partition of `bytes`, its filesystem made here (Q-114): its
/// subvolumes, and those of atomos's own the first pool holds.
fn pool_partition(
    config: &Config,
    pool: &atomos_config::schema::storage::Pool,
    bytes: u64,
    named: &Named,
) -> Result<disk::Data, Error> {
    let name = &pool.name.value;
    let role = |what: &str| named.uuid(&format!("pool:{name}:{what}"));
    let filesystem = atomos_image::btrfs::write(&atomos_image::btrfs::Filesystem {
        bytes,
        label: name,
        fsid: role("filesystem"),
        device: role("device"),
        chunk_tree: role("chunk tree"),
        top: role("top level"),
        subvolumes: pool
            .subvolumes
            .iter()
            .map(|subvolume| subvolume.name.value.as_str())
            // The runtime vault's, on the first pool, made with it
            // (Q-128).
            .chain(
                config
                    .runtime_vault_pool()
                    .filter(|first| std::ptr::eq(*first, pool))
                    .map(|_| atomos_config::schema::vault::RUNTIME_SUBVOLUME),
            )
            // The journal's, on the first pool too (Q-136).
            .chain(
                config
                    .journal_pool()
                    .filter(|first| std::ptr::eq(*first, pool))
                    .map(|_| atomos_config::schema::journal::SUBVOLUME),
            )
            // And PostgreSQL's, where it runs (Q-141).
            .chain(
                config
                    .postgres_pool()
                    .filter(|first| std::ptr::eq(*first, pool))
                    .map(|_| atomos_config::schema::postgres::SUBVOLUME),
            )
            .map(|name| atomos_image::btrfs::Subvolume {
                name,
                uuid: role(&format!("subvolume:{name}")),
            })
            .collect(),
        time: 0,
    })
    .map_err(|source| Error::Pool {
        pool: name.clone(),
        source,
    })?;
    Ok(disk::Data {
        name: name.clone(),
        bytes,
        guid: named.guid(&format!("pool:{name}")),
        filesystem: Some(filesystem),
    })
}

#[cfg(test)]
mod tests {
    //! How a virtual machine's disk is laid out: private, and the one part of a
    //! build whose determinism is not already proved by the bytes of an image.

    use atomos_config::schema::Artefact;
    use atomos_image::sparse::{Disk, Sink};

    use super::{Error, Identity, digest, installed_disk, layout, one};

    fn config(source: &str) -> atomos_config::Config {
        atomos_config::parse("vm.yaml", source).expect("the fixture parses")
    }

    const TWO_POOLS: &str = "\
name: runner
target: vm
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: work, path: /srv/work }]
    - name: cache
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: cache, path: /var/cache/runner }]
vm:
  pools:
    - pool: cache
      size: 1GiB
    - pool: data
      size: 8GiB
";

    const INSTALLED: &str = "\
name: gw
target: installation
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: work, path: /srv/work }]
";

    #[test]
    fn an_installed_disk_is_its_esp_and_the_rest_its_pool_s() {
        // V4: the ESP with the UKI and what is beside it, and the pool's
        // partition the rest of the disk, to a whole mebibyte -- held to the
        // disk it is for, and its identifiers its own.
        let config = config(INSTALLED);
        let beside = [atomos_image::fat::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: b"0123456789abcdef0123456789abcdef\n",
        }];
        let bytes = 8 << 30;
        let disk = installed_disk(&config, (b"a uki", &beside), ("data", bytes), ("gw", "S1"))
            .expect("laid out");
        assert_eq!(disk.data.len(), 1);
        assert_eq!(disk.data[0].name, "data");
        let pool = disk.data[0].bytes;
        assert_eq!(pool % (1 << 20), 0, "{pool}");
        assert!(pool < bytes - atomos_image::disk::SMALLEST_ESP, "{pool}");
        assert!(
            pool > bytes - atomos_image::disk::SMALLEST_ESP - (4 << 20),
            "{pool}"
        );
        assert_eq!(atomos_image::disk::fits(bytes, (5, 33), pool), Ok(()));
        assert_eq!(disk.beside.len(), 1);
        // Another disk of another machine: other identifiers.
        let other = installed_disk(&config, (b"a uki", &beside), ("data", bytes), ("gw", "S2"))
            .expect("laid out");
        assert_ne!(disk.guid, other.guid);
        assert_ne!(disk.data[0].guid, other.data[0].guid);
        // Too small, and a pool nobody declared: refused.
        assert!(matches!(
            installed_disk(
                &config,
                (b"a uki", &beside),
                ("data", 1 << 30),
                ("gw", "S1")
            ),
            Err(Error::TooSmall(_))
        ));
        assert!(matches!(
            installed_disk(&config, (b"a uki", &beside), ("cache", bytes), ("gw", "S1")),
            Err(Error::NoPool(name)) if name == "cache"
        ));
    }

    #[test]
    fn the_partitions_follow_the_pools_in_the_order_they_are_declared() {
        let layout = layout(&config(TWO_POOLS), b"a uki").expect("laid out");
        let names: Vec<&str> = layout.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["data", "cache"],
            "declaration order, not name order"
        );
        assert_eq!(layout.data[0].bytes, 8 << 30);
        assert_eq!(layout.data[1].bytes, 1 << 30);
    }

    #[test]
    fn the_first_pool_holds_the_runtime_vault_where_the_vault_opens_at_boot() {
        // Q-128: the keyring's subvolume is made where the pool is made, on the
        // first pool alone, and only for a machine whose vault the keyring opens.
        let holds = |source: &str, which: usize| {
            layout(&config(source), b"a uki")
                .expect("laid out")
                .data
                .remove(which)
                .filesystem
                .expect("made")
                .pieces
                .iter()
                .any(|(_, bytes)| {
                    let name = atomos_config::schema::vault::RUNTIME_SUBVOLUME.as_bytes();
                    bytes.windows(name.len()).any(|window| window == name)
                })
        };
        let opening = format!(
            "{TWO_POOLS}networks:\n  - name: wan\n    role: consumer\n    address: pppoe\n    \
             pppoe:\n      username: isp\n      password: vault:pppoe-isp\n\
             vault:\n  unlock: hypervisor\n"
        );
        assert!(holds(&opening, 0));
        assert!(!holds(&opening, 1));
        assert!(!holds(TWO_POOLS, 0));
    }

    #[test]
    fn the_first_pool_holds_the_journal_whatever_else_it_holds() {
        // Q-136: every machine with a pool keeps its journal on the first one,
        // in a subvolume made with it, and on no other.
        let holds = |which: usize| {
            layout(&config(TWO_POOLS), b"a uki")
                .expect("laid out")
                .data
                .remove(which)
                .filesystem
                .expect("made")
                .pieces
                .iter()
                .any(|(_, bytes)| bytes.windows(14).any(|window| window == b"atomos-journal"))
        };
        assert!(holds(0));
        assert!(!holds(1));
    }

    #[test]
    fn the_identifiers_are_the_configurations_and_not_the_moments() {
        // §13: two builds of one machine are one disk, so no GUID is random --
        // and two machines are two disks, so the name is in every one of them.
        let once = layout(&config(TWO_POOLS), b"a uki").expect("laid out");
        let again = layout(&config(TWO_POOLS), b"a uki").expect("laid out");
        assert_eq!(once.guid, again.guid);
        assert_eq!(once.esp, again.esp);
        assert_eq!(once.data[0].guid, again.data[0].guid);

        let other = layout(
            &config(&TWO_POOLS.replace("name: runner", "name: other")),
            b"a uki",
        )
        .expect("laid out");
        assert_ne!(once.guid, other.guid);
        assert_ne!(once.data[0].guid, other.data[0].guid);
        assert_ne!(
            once.data[0].guid, once.data[1].guid,
            "and each partition has its own"
        );
    }

    #[test]
    fn each_pool_is_made_a_filesystem_of_the_configurations_and_not_the_moments() {
        // Q-114, Q-118: the same configuration is the same filesystem, byte
        // for byte; another pool, or another machine, is another one.
        let pieces = |source: &str, which: usize| {
            layout(&config(source), b"a uki")
                .expect("laid out")
                .data
                .remove(which)
                .filesystem
                .expect("made")
                .pieces
        };
        let once = pieces(TWO_POOLS, 0);
        assert_eq!(once, pieces(TWO_POOLS, 0));
        assert_ne!(once, pieces(TWO_POOLS, 1));
        assert_ne!(
            once,
            pieces(&TWO_POOLS.replace("name: runner", "name: other"), 0)
        );
        // Its label is the pool's name, which the mounts find it by.
        let superblock = &once
            .iter()
            .find(|(at, _)| *at == 64 * 1024)
            .expect("a superblock")
            .1;
        assert_eq!(&superblock[299..304], b"data\0");
    }

    #[test]
    fn a_machine_that_is_not_virtual_is_a_disk_with_only_its_esp() {
        // Its pools are its real disks, which the installer lays out (Q-085).
        let installed = TWO_POOLS
            .replace("target: vm\n", "")
            .replace("vm:\n  pools:\n    - pool: cache\n      size: 1GiB\n    - pool: data\n      size: 8GiB\n", "");
        assert!(
            layout(&config(&installed), b"a uki")
                .expect("laid out")
                .data
                .is_empty()
        );
    }

    #[test]
    fn a_disk_with_holes_hashes_as_the_file_that_holds_it() {
        use atomos_image::sparse::{Disk, Extent};
        let extents = [
            Extent {
                at: 0,
                bytes: b"front",
            },
            Extent {
                at: 4096,
                bytes: b"middle",
            },
        ];
        let disk = Disk {
            sectors: 16,
            extents: &extents,
        };
        let mut whole = vec![0u8; 16 * 512];
        whole[..5].copy_from_slice(b"front");
        whole[4096..4102].copy_from_slice(b"middle");
        whole.extend_from_slice(b"a footer");
        assert_eq!(
            digest(&disk, b"a footer"),
            crate::manifest::hex(&openssl::sha::sha256(&whole))
        );
    }

    #[test]
    fn a_stateless_virtual_machine_is_a_disk_with_only_its_esp() {
        let layout = layout(&config("name: runner\ntarget: vm\n"), b"a uki").expect("laid out");
        assert!(layout.data.is_empty());
    }

    /// A file that takes nothing: a disk full, or gone.
    struct Refusing;

    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the disk is full"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    impl std::io::Seek for Refusing {
        fn seek(&mut self, _: std::io::SeekFrom) -> std::io::Result<u64> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    impl Sink for Refusing {
        fn set_len(&mut self, _: u64) -> std::io::Result<()> {
            Err(std::io::Error::other("the disk is full"))
        }
    }

    #[test]
    fn a_format_its_file_refuses_names_the_format_and_says_the_cause_once() {
        let disk = Disk {
            sectors: 2048,
            extents: &[],
        };
        let identity = Identity {
            name: "gw.vmdk".to_owned(),
            vhd: [0; 16],
            vmdk: 0,
        };
        for (artefact, format) in [
            (Artefact::Uki, "uki"),
            (Artefact::Qcow2, "qcow2"),
            (Artefact::Vmdk, "vmdk"),
            (Artefact::Vhd, "vhd"),
            (Artefact::Raw, "raw"),
        ] {
            let mut file: Box<dyn Sink + Send> = Box::new(Refusing);
            let error = one(artefact, b"a uki", Some(&disk), &identity, &mut file)
                .expect_err("the file takes nothing");
            assert!(
                matches!(&error, Error::Format { format: named, .. } if *named == artefact.as_str()),
                "{error:?}"
            );
            let said = atomos_modulekit::said(&error);
            assert!(
                said.starts_with(&format!("writing the {format} image: ")),
                "{said}"
            );
            assert_eq!(said.matches("the disk is full").count(), 1, "{said}");
        }
    }
}
