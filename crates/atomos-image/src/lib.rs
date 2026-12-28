// SPDX-License-Identifier: Apache-2.0

//! The encoders an image is made of: squashfs, the initramfs and the UKI, and
//! for a disk the FAT filesystem, the disk's layout written whole
//! ([`disk::write`]), the sparse raw file every hypervisor imports ([`raw`])
//! and the descriptor VMware reads it through ([`vmdk`]), and what the UKI
//! will measure into PCR 11 ([`pcr`]) -- and the one reader, [`read`], that
//! finds the UKI again in whatever a build or the installer wrote. The boot
//! disk's formats themselves -- the GPT, the layout's sizes and names, the
//! UKI's sections -- are `atomos_boot_disk`'s, read alike by the machine,
//! and the counter the TPM keeps a machine's minimum version in is
//! `atomos_version_floor`'s. A disk that holds another system is the one
//! written in place: its table read and added to
//! ([`atomos_boot_disk::gpt::read`]) and its ESP shared, by atomos-init's
//! FAT32 code ([`atomos_init::esp::shared`]) -- and, where its fallback path
//! is that system's, the firmware's boot entry that names atomos's loader
//! ([`load_option`]), first in its boot order ([`boot_order`]). The qcow2
//! files written here no build or installer ships: the disk `atomos test`
//! starts a virtual machine's UKI from ([`disk::write`]), and the one it
//! starts a disk image from, a qcow2 over the image ([`overlay`]).
//!
//! squashfs is written here rather than shelled out to `mksquashfs`, and its
//! compressor is libzstd, linked, behind a trait. See `docs/decisions/0005`,
//! `0006` and `0008`.

#![forbid(unsafe_code)]

pub mod authenticode;
pub mod boot_order;
pub mod btrfs;
pub mod disk;
pub mod fat;
pub mod initramfs;
pub mod installer;
pub mod load_option;
pub mod medium;
pub mod overlay;
pub mod pcr;
pub mod qcow2;
pub mod raw;
pub mod read;
pub mod signature_list;
pub mod sparse;
pub mod squashfs;
pub mod verity;
pub mod vmdk;
