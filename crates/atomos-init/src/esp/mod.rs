// SPDX-License-Identifier: Apache-2.0

//! What PID 1 alone reads off the ESPs: the machine record, read off every
//! ESP before the vault opens and handed on to the unit that opens it
//! ([`record`], decision 0304 §3). The ESP's names, files and boot counts
//! are the boot disk's ([`atomos_boot_disk::esp`]); the partition behind a
//! mounted ESP, which the record's writer reaches its rooms by, is
//! [`atomos_init_interface::partition`]'s.

pub mod record;
