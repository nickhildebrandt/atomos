// SPDX-License-Identifier: Apache-2.0

//! The rule of a hard need (REQ-BUILD-794; the studio router's backup,
//! assurance-r14-1). A unit that names another by `Requires=`,
//! `Requisite=` or `BindsTo=`, or by a link of its `.requires` directory,
//! fails its start at every boot where the image has no unit of that name
//! -- "Unit ... not found" -- or masks it, and a module that names one
//! another module lays only on some machines writes a unit that never
//! starts there. Every unit, drop-in and link the unit builder placed is
//! read; a unit is held where the first entry of its name along its
//! manager's directories is a file or reaches one, an instance with no
//! entry of its own where its template is so held, and a device always,
//! which udev names as the machine runs ([`every_hard_need_is_held`]) --
//! what [`super::fit_to_ship`] asks of a finished image.

use atomos_modulekit::rootfs::Rootfs;

use super::Carries;

/// The rule of a hard need, alone: no unit the unit builder placed -- a
/// unit's file, a drop-in, a link of a `.requires` directory, of the
/// machine's manager or a person's -- hard-needs (`Requires=`,
/// `Requisite=`, `BindsTo=`) a unit the image does not hold
/// (`units::needed`). What [`super::fit_to_ship`] asks of the finished image.
///
/// # Errors
///
/// [`Carries::Unheld`], naming the first such need, in the order of the
/// files' paths ([`unheld_needs`]).
pub fn every_hard_need_is_held(image: &Rootfs) -> Result<(), Carries> {
    unheld_needs(image).into_iter().next().map_or(Ok(()), Err)
}

/// Every hard need of a unit the unit builder placed in `image` that names a
/// unit the image does not hold, each as [`Carries::Unheld`], in the order
/// of the files' paths: none where it holds each.
#[must_use]
pub fn unheld_needs(image: &Rootfs) -> Vec<Carries> {
    crate::units::needed::unheld(image)
        .into_iter()
        .map(|need| Carries::Unheld {
            file: need.file,
            said: need.said,
            name: need.name,
            fails: need.fails,
        })
        .collect()
}
