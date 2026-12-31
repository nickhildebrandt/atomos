// SPDX-License-Identifier: Apache-2.0

//! The boot disk's formats, as the build writes them and the machine
//! reads them (repo-structure R1, archreview-r1 A8): the GUID partition
//! table ([`gpt`]) in the disk's own sectors ([`sector`]), the layout of
//! a boot disk and its two slots ([`disk`]), the ESP's files -- the machine's ID, the versions' UKIs and
//! the boots systemd-boot counts ([`esp`]) -- systemd-boot's variables and
//! the version a slot holds ([`slot`]), the verified root the signed
//! command line names ([`verity`]), the Unified Kernel Image's sections
//! ([`uki`]) and the PE headers they are read through ([`pe`]), and the
//! words PID 1 and the build share for a start ([`boot`]) and for a
//! measured image's share ([`measurement`]).
//!
//! A crate of its own, so that PID 1, the image's build, the installer and
//! the updater on the machine read the one disk by one code, and none of
//! them links another's program or the build's side: no cryptography
//! (PID 1 links the C library alone), no FAT code of its own -- the ESP's
//! volume is atomos's one FAT implementation's (`atomos_fat`,
//! D-20261223-0355) -- and no syscall.
//!
//! A version's UKI on the ESP, named for the moment it was built:
//!
//! ```
//! use atomos_boot_disk::disk;
//!
//! let name = disk::boot_image("20261209t0130z");
//! assert_eq!(name, "EFI/ATOMOS/atomos_20261209t0130z.efi");
//! assert_eq!(disk::version_of("atomos_20261209t0130z"), Some("20261209t0130z"));
//! assert_eq!(disk::version_of("BOOTX64"), None);
//! ```

#![forbid(unsafe_code)]

pub mod boot;
pub mod disk;
pub mod esp;
pub mod gpt;
pub mod measurement;
pub mod pe;
pub mod sector;
pub mod slot;
pub mod uki;
pub mod verity;
