// SPDX-License-Identifier: Apache-2.0

//! A daemon a package ships, run as a user of its own rather than root:
//! its unit told the user, and the capabilities its hardening keeps handed
//! to that user, in a drop-in beside the hardening's.

use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_unit_file::written::Part;

use super::drop_ins::unsayable_daemon;
use super::{DIRECTORY, Daemon, ID, text_or_refusal, unit_of};
use crate::systemfile::SystemFile;

/// A daemon a package ships, run as `user` rather than root: told its user,
/// and the capabilities its hardening keeps ([`super::harden`]) handed to that user
/// (`AmbientCapabilities=`, reset first like every list) -- a process that
/// is not root holds none otherwise -- in a drop-in beside its hardening.
/// Its group stays its unit's.
///
/// # Errors
///
/// [`Error::Unsupported`] for a unit name that is not one or a user's name
/// that is none an account takes; [`Error::Tree`], naming the drop-in.
pub fn run_as(rootfs: &mut Rootfs, daemon: &Daemon<'_>, user: &str) -> Result<(), Error> {
    let named = !user.is_empty()
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if let Some(problem) = unsayable_daemon(daemon)
        .or_else(|| (!named).then(|| format!("{user:?} is not an account's name")))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!("the user of {}: {problem}", daemon.unit),
        });
    }
    let mut capabilities = daemon.capabilities.to_vec();
    capabilities.sort_unstable();
    capabilities.dedup();
    let kept: Vec<&str> = capabilities.iter().map(|c| c.directive()).collect();
    let mut part = Part::new("Service");
    part.directive("User", user)
        .directive("AmbientCapabilities", "")
        .directive("AmbientCapabilities", kept.join(" "));
    let drop_in = unit_of([part]);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{}.d/91-atomos-user.conf", daemon.unit),
            contents: text_or_refusal(&drop_in, &format!("the user of {}", daemon.unit))?,
            because: format!(
                "{} runs as {user}, with the capabilities its hardening keeps",
                daemon.unit
            ),
        },
    )
}
