// SPDX-License-Identifier: Apache-2.0

//! The files a build writes: the system once, in every format the
//! configuration names (Q-085).
//!
//! A disk is the UKI on an ESP, the system image and its verity partition in
//! slot A, slot B empty, and a marked member per pool for a virtual machine
//! (decision 0061, Q-370); each disk format is another way of writing that
//! one disk down -- so the disk is laid out once, and every format is written
//! from the same layout. Once the UKI and the system exist the formats do not
//! depend on each other, so each is written on a thread of its own, the UKI
//! itself among them (Q-110).

use std::io::Write as _;

use atomos_config::schema::{Artefact, Config, Target};
use atomos_image::disk;
use atomos_image::sparse::{Disk, Sink, Stretch};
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
    (uki, system): (&[u8], disk::System<'_>),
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
            format: artefact.word(),
            source,
        })?;
        files.push((*artefact, file));
    }

    let mut layout = if artefacts.iter().any(|artefact| artefact.is_disk()) {
        Some(layout(config, uki, system))
    } else {
        None
    };
    // The partitions the machine may create its pools on, listed on its ESP
    // by the build that marked them (Q-370).
    let listed = layout.as_ref().map_or_default(listed);
    let beside = [atomos_image::fat::File {
        path: disk::MEMBERS_FILE,
        contents: listed.as_bytes(),
    }];
    if let Some(layout) = layout.as_mut()
        && !layout.data.is_empty()
    {
        layout.beside = &beside;
    }
    let laid = layout.as_ref().map(disk::lay_out).transpose()?;
    let extents = match (&laid, &layout) {
        (Some(laid), Some(_)) => laid.extents(),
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
                        format: artefact.word(),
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
    let format = artefact.word();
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
    hex::encode(hasher.finish())
}

/// How the disk is laid out: the UKI on the ESP, the system in slot A
/// (decision 0061), and for a virtual machine a partition per pool in the order the configuration declares them, each the
/// size `vm.pools` gives it — which the check step has already made sure
/// exists — empty, and marked as the pool's one member: the machine creates
/// the pool on it at its first start (Q-370), never the build. A machine that
/// is not virtual gets the ESP and the slots alone: its pools are its real disks, which the
/// installer lays out (Q-085) -- [`installed_disk`].
///
/// The identifiers are **derived from the configuration**, never random: a
/// fresh GUID per build would make two builds of one machine two different
/// disks (§13). The name of the build and what the identifier is for go into a
/// digest, and a partition keeps its identifier for as long as its pool keeps
/// its name.
fn layout<'a>(config: &Config, uki: &'a [u8], system: disk::System<'a>) -> disk::Layout<'a> {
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
            data.push(member_partition(&pool.name.value, 1, bytes, &named));
        }
    }
    disk::Layout {
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside: &[],
        system: Some(system),
        data,
        whole: None,
    }
}

/// The list of the members `layout` marks, as the machine reads it from
/// its ESP (Q-370): every data partition, by its name and its GUID.
#[must_use]
pub fn listed(layout: &disk::Layout<'_>) -> String {
    let members: Vec<(&str, atomos_image::gpt::Guid)> = layout
        .data
        .iter()
        .map(|data| (data.name.as_str(), data.guid))
        .collect();
    disk::members_list(&members)
}

/// One disk of an installed machine (V4): its partition table, an ESP with
/// the UKI and `beside` it what the installer writes to every disk's -- the
/// machine's ID and the copy of its settings (Q-130) -- both slots, and the
/// partition of the pool called `pool` the disk is the `member`th member of,
/// counted from one: the rest of the disk, empty and marked, which the
/// machine creates the pool on at its first start (Q-370). A disk of `bytes`
/// that does not hold that, with the least a pool is, is refused (Q-070). Its
/// slots are empty until the installer writes the system into them (roadmap
/// M8.15): the system still travels in the UKI.
///
/// Its identifiers are derived as a virtual machine's disk's are, from the
/// machine -- its name, `machine` -- and the disk's `serial`: never random,
/// and another for every disk of every machine.
///
/// # Errors
///
/// [`Error::TooSmall`], or [`Error::NoPool`].
pub fn installed_disk<'a>(
    config: &Config,
    (uki, beside): (&'a [u8], &'a [atomos_image::fat::File<'a>]),
    (pool, member, bytes): (&str, u32, u64),
    (machine, serial): (&str, &str),
) -> Result<disk::Layout<'a>, Error> {
    let declared = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .find(|declared| declared.name.value == pool)
        .ok_or_else(|| Error::NoPool(pool.to_owned()))?;
    let least = atomos_config::schema::vm::MINIMUM_POOL;
    disk::fits(bytes, least)?;
    // What is left once the tables, the ESP and the slots are placed, to a
    // whole mebibyte: the pool's.
    let around = disk::fits(0, 0).err().map_or(0, |none| none.needs);
    let rest = (bytes / 512 * 512 - around) / (1 << 20) * (1 << 20);
    let named = Named(format!("{machine}:{serial}"));
    let data = vec![member_partition(&declared.name.value, member, rest, &named)];
    Ok(disk::Layout {
        guid: named.guid("disk"),
        esp: named.guid("esp"),
        uki,
        beside,
        system: None,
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

    fn guid(&self, role: &str) -> atomos_image::gpt::Guid {
        atomos_image::gpt::Guid::from_bytes(self.derived(role))
    }
}

/// The partition of `bytes` that is the `number`th member of the pool
/// `pool`: empty, marked by its type and its name (Q-370), its identifier
/// derived as the disk's are.
fn member_partition(pool: &str, number: u32, bytes: u64, named: &Named) -> disk::Data {
    disk::Data {
        name: disk::member(pool, number),
        bytes,
        guid: named.guid(&format!("pool:{pool}")),
    }
}

#[cfg(test)]
mod tests {
    //! How a virtual machine's disk is laid out: private, and the one part of a
    //! build whose determinism is not already proved by the bytes of an image.

    use atomos_config::schema::Artefact;
    use atomos_image::sparse::{Disk, Sink};

    use super::{Error, Identity, digest, installed_disk, layout, one};

    /// A system of one block, and its verity partition, for a layout to put
    /// in slot A.
    fn system() -> atomos_image::disk::System<'static> {
        static WRITTEN: std::sync::OnceLock<(Vec<u8>, atomos_image::verity::Written)> =
            std::sync::OnceLock::new();
        let (image, written) = WRITTEN.get_or_init(|| {
            let image = vec![7; atomos_image::verity::BLOCK];
            let written = atomos_image::verity::write(&image, [0; 32], [0; 16]).expect("one block");
            (image, written)
        });
        atomos_image::disk::System {
            image,
            verity: &written.partition,
            held: written.verity,
        }
    }

    fn config(source: &str) -> atomos_config::schema::Config {
        atomos_config::read("vm.yaml", source).expect("the fixture parses")
    }

    const TWO_POOLS: &str = "\
name: runner
target: vm
storage:
  pools:
    - name: data
      disks: 1
      mirrored: false
      subvolumes: [{ name: work, path: /srv/work }]
    - name: cache
      disks: 1
      mirrored: false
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
      mirrored: false
      subvolumes: [{ name: work, path: /srv/work }]
";

    #[test]
    fn an_installed_disk_is_its_esp_and_its_slots_and_the_rest_its_pool_s() {
        // V4: the ESP with the UKI and what is beside it, and the pool's
        // partition the rest of the disk, to a whole mebibyte -- held to the
        // disk it is for, and its identifiers its own.
        let config = config(INSTALLED);
        let beside = [atomos_image::fat::File {
            path: "EFI/ATOMOS/MACHINE.ID",
            contents: b"0123456789abcdef0123456789abcdef\n",
        }];
        let bytes = 64 << 30;
        let disk = installed_disk(
            &config,
            (b"a uki", &beside),
            ("data", 1, bytes),
            ("gw", "S1"),
        )
        .expect("laid out");
        assert_eq!(disk.data.len(), 1);
        assert_eq!(disk.data[0].name, "data:1");
        let pool = disk.data[0].bytes;
        assert_eq!(pool % (1 << 20), 0, "{pool}");
        assert!(pool <= bytes - atomos_image::disk::BOOT_DISK, "{pool}");
        assert!(
            pool > bytes - atomos_image::disk::BOOT_DISK - (4 << 20),
            "{pool}"
        );
        assert_eq!(atomos_image::disk::fits(bytes, pool), Ok(()));
        assert_eq!(disk.beside.len(), 1);
        // Another disk of another machine: other identifiers.
        let other = installed_disk(
            &config,
            (b"a uki", &beside),
            ("data", 2, bytes),
            ("gw", "S2"),
        )
        .expect("laid out");
        assert_eq!(other.data[0].name, "data:2", "the second member");
        assert_ne!(disk.guid, other.guid);
        assert_ne!(disk.data[0].guid, other.data[0].guid);
        // Too small, and a pool nobody declared: refused.
        assert!(matches!(
            installed_disk(
                &config,
                (b"a uki", &beside),
                ("data", 1, 16 << 30),
                ("gw", "S1")
            ),
            Err(Error::TooSmall(_))
        ));
        assert!(matches!(
            installed_disk(
                &config,
                (b"a uki", &beside),
                ("cache", 1, bytes),
                ("gw", "S1")
            ),
            Err(Error::NoPool(name)) if name == "cache"
        ));
    }

    #[test]
    fn the_partitions_follow_the_pools_in_the_order_they_are_declared() {
        let layout = layout(&config(TWO_POOLS), b"a uki", system());
        let names: Vec<&str> = layout.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["data:1", "cache:1"],
            "declaration order, not name order: each its pool's one member"
        );
        assert_eq!(layout.data[0].bytes, 8 << 30);
        assert_eq!(layout.data[1].bytes, 1 << 30);
        // Each listed for the ESP, by its name and its partition's GUID
        // (Q-370).
        assert_eq!(
            super::listed(&layout),
            format!(
                "data:1 {}\ncache:1 {}\n",
                layout.data[0].guid.written(),
                layout.data[1].guid.written()
            )
        );
    }

    /// Where a test's build writes its files: a directory, one a format.
    struct Files(std::path::PathBuf);

    impl super::Outputs for Files {
        fn open(&mut self, artefact: Artefact) -> std::io::Result<Box<dyn Sink + Send>> {
            Ok(Box::new(std::fs::File::create(
                self.0.join(format!("runner.{}", artefact.word())),
            )?))
        }
    }

    #[test]
    fn a_virtual_machine_s_disk_lists_its_members_on_its_esp_and_a_bare_one_none() {
        // Q-370: the partitions the machine may create its pools on, listed
        // beside the UKI by the build that marked them -- read back as a
        // hypervisor shows the disk; and a machine without pools lists none.
        let directory = tempfile::tempdir().expect("a directory");
        for (source, expected) in [
            (
                TWO_POOLS,
                Some(super::listed(&layout(
                    &config(TWO_POOLS),
                    b"MZ uki",
                    system(),
                ))),
            ),
            ("name: runner\ntarget: vm\n", None),
        ] {
            let config = config(source);
            let written = super::write(
                &config,
                (b"MZ uki", system()),
                &mut Files(directory.path().to_owned()),
                &crate::progress::Silent,
            )
            .expect("written");
            assert_eq!(
                written
                    .iter()
                    .map(|output| output.format)
                    .collect::<Vec<_>>(),
                ["qcow2"]
            );
            let read = atomos_image::read::image(&directory.path().join("runner.qcow2"))
                .expect("read back");
            assert_eq!(read.uki, b"MZ uki");
            assert_eq!(read.members.map(String::from_utf8), expected.map(Ok));
        }
    }

    #[test]
    fn a_pool_s_partition_is_empty_and_the_disk_holds_nothing_on_it() {
        // Q-370: the machine creates the pool at its first start, so the
        // build writes nothing to its partition -- not a byte, which the
        // machine finds it empty by.
        let layout = layout(&config(TWO_POOLS), b"a uki", system());
        let laid = atomos_image::disk::lay_out(&layout).expect("laid out");
        let placed = atomos_image::disk::place(&layout.data);
        for (first, sectors) in placed.data {
            let (start, end) = (first * 512, (first + sectors) * 512);
            assert!(
                !laid
                    .extents()
                    .iter()
                    .any(|extent| extent.at < end && extent.at + extent.bytes.len() as u64 > start),
                "something written on a pool's partition"
            );
        }
    }

    #[test]
    fn the_identifiers_are_the_configurations_and_not_the_moments() {
        // §13: two builds of one machine are one disk, so no GUID is random --
        // and two machines are two disks, so the name is in every one of them.
        let once = layout(&config(TWO_POOLS), b"a uki", system());
        let again = layout(&config(TWO_POOLS), b"a uki", system());
        assert_eq!(once.guid, again.guid);
        assert_eq!(once.esp, again.esp);
        assert_eq!(once.data[0].guid, again.data[0].guid);

        let other = layout(
            &config(&TWO_POOLS.replace("name: runner", "name: other")),
            b"a uki",
            system(),
        );
        assert_ne!(once.guid, other.guid);
        assert_ne!(once.data[0].guid, other.data[0].guid);
        assert_ne!(
            once.data[0].guid, once.data[1].guid,
            "and each partition has its own"
        );
    }

    #[test]
    fn a_machine_that_is_not_virtual_is_a_disk_with_only_its_esp_and_its_slots() {
        // Its pools are its real disks, which the installer lays out (Q-085);
        // its system is in slot A as on every disk (decision 0061).
        let installed = TWO_POOLS
            .replace("target: vm\n", "")
            .replace("vm:\n  pools:\n    - pool: cache\n      size: 1GiB\n    - pool: data\n      size: 8GiB\n", "");
        assert!(
            layout(&config(&installed), b"a uki", system())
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
            hex::encode(openssl::sha::sha256(&whole))
        );
    }

    #[test]
    fn a_stateless_virtual_machine_is_a_disk_with_only_its_esp_and_its_slots() {
        let layout = layout(&config("name: runner\ntarget: vm\n"), b"a uki", system());
        assert!(layout.data.is_empty());
        let system = layout.system.expect("the system in slot A");
        assert_eq!(system.held, self::system().held);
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
                matches!(&error, Error::Format { format: named, .. } if *named == artefact.word()),
                "{error:?}"
            );
            let said = atomos_journal::said(&error);
            assert!(
                said.starts_with(&format!("writing the {format} image: ")),
                "{said}"
            );
            assert_eq!(said.matches("the disk is full").count(), 1, "{said}");
        }
    }
}
