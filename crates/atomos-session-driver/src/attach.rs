// SPDX-License-Identifier: Apache-2.0

//! A virtual device's event node, by which the session's take of it is
//! known.
//!
//! A device's keys reach the session only once the compositor holds its
//! event node open: logind opens it for the compositor (`TakeDevice`)
//! once udev announced it and libinput asked for it, and from then on the
//! kernel keeps every event the device sends for that descriptor. An
//! opening of the node does not tell that take apart: logind opens every
//! device with keys for its own watch of power buttons too, before the
//! compositor's take or after it. So the compositor tells its observer
//! each device the session took, by its node's name, once logind answered
//! its `TakeDevice` ([`crate::observer::Observer::took`]); the driver reads
//! which node the kernel gave the device it made ([`node_of`]) and waits
//! for that word.

use std::path::{Path, PathBuf};

/// Where sysfs shows the input devices.
pub const CLASS: &str = "/sys/class/input";

/// Why a device's node was not known.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// sysfs names no event node for the device.
    #[error("{} names no event node", device.display())]
    NoNode {
        /// The device's directory in sysfs.
        device: PathBuf,
    },
}

/// The event node of the device `system_name` (`input7`, the name
/// [`atomos_syscall::uinput::Emitter::system_name`] answers) as `class`
/// ([`CLASS`]) shows it: the one `event<N>` beneath its directory.
///
/// # Errors
///
/// [`Error::NoNode`] where it shows none.
pub fn node_of(class: &Path, system_name: &str) -> Result<String, Error> {
    let device = class.join(system_name);
    std::fs::read_dir(&device)
        .ok()
        .and_then(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .find(|name| {
                    name.strip_prefix("event")
                        .is_some_and(|number| number.parse::<u32>().is_ok())
                })
        })
        .ok_or(Error::NoNode { device })
}

#[cfg(test)]
mod tests {
    use super::{Error, node_of};

    #[test]
    fn a_device_s_node_is_the_one_event_beneath_it() {
        let class = tempfile::tempdir().expect("a directory");
        for path in [
            "input7/event12",
            "input7/capabilities",
            "input7/eventual",
            "input8",
        ] {
            std::fs::create_dir_all(class.path().join(path)).expect("made");
        }
        assert_eq!(node_of(class.path(), "input7").expect("found"), "event12");
        let none = node_of(class.path(), "input8").expect_err("none");
        assert_eq!(
            none.to_string(),
            format!(
                "{} names no event node",
                class.path().join("input8").display()
            )
        );
        assert!(matches!(
            node_of(class.path(), "input9"),
            Err(Error::NoNode { .. })
        ));
    }
}
