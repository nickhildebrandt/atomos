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
                atomos_image::qcow2::write(disk, &mut out).map_err(|e| failed(e.into()))?;
            (packed.bytes, out.sha256())
        }
        (Artefact::Vmdk, Some(disk)) => {
            let mut out = manifest::Hashing::new(file);
            let bytes = atomos_image::vmdk::write(disk, &identity.name, identity.vmdk, &mut out)
                .map_err(|e| failed(e.into()))?;
            (bytes, out.sha256())
        }
        // Written with holes, so hashed from what the disk is rather than
        // from what was written: the file's hash, which `sha256sum` gives.
        (Artefact::Raw, Some(disk)) => {
            let bytes = atomos_image::raw::write(disk, file).map_err(|e| failed(e.into()))?;
            (bytes, digest(disk, &[]))
        }
        (Artefact::Vhd, Some(disk)) => {
            let bytes =
                atomos_image::vhd::write(disk, identity.vhd, file).map_err(|e| failed(e.into()))?;
            let footer = atomos_image::vhd::footer(bytes - atomos_image::vhd::FOOTER, identity.vhd);
            (bytes, digest(disk, &footer))
        }
        _ => {
            let mut out = manifest::Hashing::new(file);
            out.write_all(uki).map_err(|e| failed(e.into()))?;
            (uki.len() as u64, out.sha256())
        }
    };
    file.flush().map_err(|e| failed(e.into()))?;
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
/// disks, which the installer lays out (Q-085).
///
/// The identifiers are **derived from the configuration**, never random: a
/// fresh GUID per build would make two builds of one machine two different
/// disks (§13). The name of the build and what the identifier is for go into a
/// digest, and a partition keeps its identifier for as long as its pool keeps
/// its name -- and a filesystem its UUIDs, a subvolume its own for as long as
/// it keeps its name. Its times are the epoch, as every file in the image has.
fn layout<'a>(config: &Config, uki: &'a [u8]) -> Result<disk::Layout<'a>, Error> {
    let derived = |role: &str| {
        let digest = crate::keys::digest(format!("atomos:{}:{role}", config.name.value).as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes
    };
    // A UUID made from a name, as RFC 9562 has it: version 8, its variant.
    let uuid = |role: &str| {
        let mut bytes = derived(role);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        bytes
    };
    let guid = |role: &str| atomos_image::gpt::Guid::from_bytes(derived(role));
    let sizes = config.vm.as_ref().map(|vm| &vm.value);
    let mut data = Vec::new();
    if config.target_or_default() == Target::Vm {
        for pool in config.storage.iter().flat_map(|storage| &storage.pools) {
            let name = &pool.name.value;
            let bytes = sizes
                .and_then(|vm| vm.size(name))
                .map_or(atomos_config::schema::vm::MINIMUM_POOL, |size| {
                    size.value.bytes()
                });
            let role = |what: &str| uuid(&format!("pool:{name}:{what}"));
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
                    // And Caddy's, where a site of Let's Encrypt's is kept
                    // (Q-202).
                    .chain(
                        config
                            .sites_pool()
                            .filter(|first| std::ptr::eq(*first, pool))
                            .map(|_| atomos_config::schema::sites::SUBVOLUME),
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
            data.push(disk::Data {
                name: name.clone(),
                bytes,
                guid: guid(&format!("pool:{name}")),
                filesystem: Some(filesystem),
            });
        }
    }
    Ok(disk::Layout {
        guid: guid("disk"),
        esp: guid("esp"),
        uki,
        beside: &[],
        data,
    })
}

#[cfg(test)]
mod tests {
    //! How a virtual machine's disk is laid out: private, and the one part of a
    //! build whose determinism is not already proved by the bytes of an image.

    use super::{digest, layout};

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
      subvolumes: [{ name: work, mount: /srv/work }]
    - name: cache
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: cache, mount: /var/cache/runner }]
vm:
  pools:
    - pool: cache
      size: 1GiB
    - pool: data
      size: 8GiB
";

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
    fn the_first_pool_holds_caddy_s_where_a_site_is_of_let_s_encrypt_s() {
        // Q-202: made where the pool is made, on the first pool alone, and
        // only where a site asks Let's Encrypt for a certificate.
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
                    let name = atomos_config::schema::sites::SUBVOLUME.as_bytes();
                    bytes.windows(name.len()).any(|window| window == name)
                })
        };
        let site = |certificate: &str| {
            format!(
                "{TWO_POOLS}domain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
                 consumer\n    address: dhcp\n    public: true\napps:\n  - name: shop\n    \
                 description: A thing\n    command: [/usr/bin/thing]\n    isolated: false\n    \
                 port: 8080\n{certificate}vault:\n  unlock: hypervisor\n"
            )
        };
        let public = site("    certificate: public\nacme:\n  email: ops@office.example.com\n");
        assert!(holds(&public, 0));
        assert!(!holds(&public, 1));
        assert!(
            !holds(&site(""), 0),
            "the internal CA's are made at every boot"
        );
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
}
