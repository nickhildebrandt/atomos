// SPDX-License-Identifier: Apache-2.0

//! The classes and permissions programs in user space ask the policy
//! about, beside the kernel's: an object manager -- systemd for its units
//! and its own manager, the message bus for its names and messages --
//! asks libselinux whether a context may act on another, by a class and a
//! permission the kernel never judges. libselinux answers a class or a
//! permission the policy does not name by the policy's word on unknown
//! ones, which the base's `handleunknown reject` makes a refusal, for a
//! permissive domain too: without these every `systemctl` call and the
//! message bus's every name were refused once the policy is loaded (the
//! first boot of a test image with the base said so). A permission is
//! added to the kernel's class of its name after the kernel's own, which
//! keep the kernel's numbering; a class the kernel does not define is
//! ordered after the kernel's.

/// A class, of the kernel's or of user space alone, and the permissions
/// an object manager asks of it, and who asks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    /// The class's name.
    pub class: &'static str,
    /// The permissions asked, in the order they are numbered after the
    /// kernel's.
    pub permissions: &'static [&'static str],
    /// The object manager that asks them, and of what.
    pub why: &'static str,
}

/// Every class and permission an object manager atomos ships asks about.
pub const ASKED: [Asked; 3] = [
    Asked {
        class: "system",
        permissions: &[
            "halt",
            "reboot",
            "status",
            "start",
            "stop",
            "enable",
            "disable",
            "reload",
            "undefined",
        ],
        why: "systemd, of its manager, which is a context of the kernel's class system: what \
              a call on its bus does to the machine or to a unit without a label of its own",
    },
    Asked {
        class: "service",
        permissions: &[
            "start",
            "stop",
            "status",
            "reload",
            "enable",
            "disable",
            "undefined",
        ],
        why: "systemd, of a unit, by its unit file's label: starting it, stopping it, reading \
              its state, reloading it, enabling and disabling it",
    },
    Asked {
        class: "dbus",
        permissions: &["acquire_svc", "send_msg"],
        why: "the message bus, dbus-daemon: owning a name, and sending a message to its owner",
    },
];

#[cfg(test)]
mod tests {
    use super::ASKED;
    use crate::base::classes::{CLASSES, COMMONS};

    /// Verifies: M4.327. Technique: partition over the table. Oracle:
    /// specification -- each class asked once, its permissions once each,
    /// and none of them one the kernel already numbers for that class.
    #[test]
    fn each_class_is_asked_once_and_no_permission_is_one_the_kernel_numbers() {
        let mut classes: Vec<&str> = ASKED.iter().map(|asked| asked.class).collect();
        classes.sort_unstable();
        classes.dedup();
        assert_eq!(classes.len(), ASKED.len());
        for asked in ASKED {
            let mut permissions = asked.permissions.to_vec();
            permissions.sort_unstable();
            permissions.dedup();
            assert_eq!(
                permissions.len(),
                asked.permissions.len(),
                "{}",
                asked.class
            );
            let kernel_s: Vec<&str> = CLASSES
                .iter()
                .filter(|class| class.name == asked.class)
                .flat_map(|class| {
                    let common = COMMONS.iter().find(|(name, _)| Some(*name) == class.common);
                    let common: &[&str] = common.map_or(&[], |(_, permissions)| permissions);
                    common.iter().chain(class.permissions).copied()
                })
                .collect();
            for permission in asked.permissions {
                assert!(
                    !kernel_s.contains(permission),
                    "{} {permission}",
                    asked.class
                );
            }
        }
    }
}
