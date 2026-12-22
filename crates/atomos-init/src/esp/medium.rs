// SPDX-License-Identifier: Apache-2.0

//! A disk read and written by position, for what is changed in place on one
//! that holds another system (decision 0061): the shared ESP, by
//! [`super::shared::Shared`], here; the partition table and the slots, by
//! `atomos install`. A file or a device is one, and the trials of one the
//! installer makes (`atomos_image::medium`) are too.

use std::fs::File;
use std::os::unix::fs::FileExt as _;

/// A disk read and written by position.
pub trait Medium {
    /// `bytes` filled from what the disk holds at byte `at`.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error>;

    /// `bytes` written onto the disk at byte `at`.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error>;

    /// Everything stored so far on the disk itself, past every cache, before
    /// anything stored after: what puts one write before another where a
    /// power cut between them would otherwise leave the later one alone.
    ///
    /// # Errors
    ///
    /// What the disk said.
    fn settled(&self) -> Result<(), std::io::Error>;
}

impl Medium for File {
    fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
        self.read_exact_at(bytes, at)
    }

    fn store(&self, bytes: &[u8], at: u64) -> Result<(), std::io::Error> {
        self.write_all_at(bytes, at)
    }

    fn settled(&self) -> Result<(), std::io::Error> {
        self.sync_data()
    }
}
