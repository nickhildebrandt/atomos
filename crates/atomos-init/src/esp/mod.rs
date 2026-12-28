// SPDX-License-Identifier: Apache-2.0

//! The ESP read and written in place, FAT32 by atomos's own code
//! ([`shared`], with the [`long_names`] it reads and writes and the
//! [`medium`] it goes through): what `atomos install --beside` puts on
//! another system's ESP, and what PID 1 repairs before the volume is
//! mounted -- one file under two names, which the kernel's driver leaves
//! when a power cut stops a rename (decision 0067). What the ESP holds and
//! where is the boot disk's (`atomos_boot_disk::esp`); the FAT code stays
//! here until atomos's one FAT implementation takes it (D-20261223-0355).

pub mod long_names;
pub mod medium;
pub mod shared;
