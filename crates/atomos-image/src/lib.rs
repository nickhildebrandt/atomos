// SPDX-License-Identifier: Apache-2.0

//! The encoders an image is made of: squashfs and the UKI -- the initramfs
//! by its one writer, `atomos-initramfs` -- and for a disk the sparse raw
//! file every hypervisor imports ([`raw`]) and the descriptor VMware reads
//! it through ([`vmdk`]), and what the UKI will measure into PCR 11
//! ([`pcr`]) -- the boot disk's own formats, its GPT and the UKI's
//! sections, being `atomos_boot_disk`'s, read through the one reader of a
//! PE image's headers, `atomos_pe`, which the machine reads them by -- and
//! the one reader, [`read`], that finds the UKI again in whatever a build or the
//! installer wrote, by the one model of systemd-boot's menu,
//! [`boot_entries`]: which file is an entry, the order it starts them in and
//! the title it shows each. The ESP on a disk is the one FAT implementation's
//! ([`atomos_fat::write`]), laid out here. A disk that holds another system
//! is the one written in place: its table read and added to
//! ([`atomos_boot_disk::gpt::read`]) and its ESP shared,
//! by the one FAT implementation's editor ([`atomos_fat::edit`]) -- and, where
//! its fallback path is that system's, the firmware's boot entry that names
//! atomos's loader ([`load_option`]), first in its boot order
//! ([`boot_order`]). A UKI's Authenticode signature is made and believed
//! here ([`signed_data`]), and an image is admitted to be written by the
//! certificates the running image names and the version it says of itself
//! ([`admission`]). The policy of the kernel's IPE that names the image's
//! root hash is written here too ([`ipe`]). The qcow2 files written here
//! no build or installer ships: the disk `atomos test` starts a virtual machine's UKI from
//! ([`disk::write`]), and the one it starts a disk image from, a qcow2 over
//! the image ([`overlay`]). The counter the TPM keeps a machine's minimum
//! version in is `atomos_version_floor`'s, read alike by the updater on the
//! machine.
//!
//! squashfs is written here rather than shelled out to `mksquashfs`, and its
//! compressor is libzstd, linked, behind a trait. See `docs/decisions/0005`,
//! `0006` and `0008`.

#![forbid(unsafe_code)]

// The one reader of a PE image's headers, a crate of its own without the
// standard library, which atomos's own stub reads the UKI by too: named
// here as this crate's modules named it.
use atomos_pe as pe;

pub mod admission;
pub mod authenticode;
pub mod boot_entries;
pub mod boot_order;
pub mod disk;
pub mod entries;
pub mod installer;
pub mod ipe;
pub mod load_option;
pub mod medium;
pub mod overlay;
pub mod pcr;
pub mod qcow2;
pub mod raw;
pub mod read;
pub mod signature_list;
pub mod signed_data;
pub mod sparse;
pub mod squashfs;
pub mod verity;
pub mod vmdk;
