// SPDX-License-Identifier: Apache-2.0

//! The squashfs, initramfs and UKI encoders.
//!
//! squashfs is written here rather than shelled out to `mksquashfs`, and the
//! compressor is our own zstd behind a trait. See `docs/decisions/0005` and
//! `0006`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod disk;
pub mod fat;
pub mod gpt;
pub mod initramfs;
pub mod qcow2;
pub mod squashfs;
pub mod uki;
