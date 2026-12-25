// SPDX-License-Identifier: Apache-2.0

//! The kernel's announcement of one of its devices, as it sends it to the
//! kernel's group of a `NETLINK_KOBJECT_UEVENT` socket
//! (`lib/kobject_uevent.c`): `<action>@<path>` and a NUL, then the
//! announcement's fields, `KEY=value` and a NUL each -- `ACTION`,
//! `DEVPATH`, `SUBSYSTEM`, `SEQNUM` and what the device adds. A driver of a
//! hardware monitor that calls `hwmon_notify_event()` announces a change of
//! its monitor this way too.
//!
//! [`Announcement::read`] takes exactly that form and nothing else, held to
//! any input by the fuzz target `read_kernel_announcements`. The socket is its
//! caller's: this crate reaches no process and no network.
//!
//! # Example
//!
//! ```
//! use atomos_hardware::uevent::{Action, Announcement};
//!
//! let said = b"add@/devices/virtual/hwmon/hwmon3\0ACTION=add\0SUBSYSTEM=hwmon\0SEQNUM=7\0";
//! let announcement = Announcement::read(said).expect("the kernel's form");
//! assert_eq!(announcement.action(), Action::Add);
//! assert_eq!(announcement.subsystem(), Some(&b"hwmon"[..]));
//! ```

/// What happened to a device: the kernel's `kobject_actions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// `add`: it is there.
    Add,
    /// `remove`: it is gone.
    Remove,
    /// `change`: something of it changed.
    Change,
    /// `move`: it was renamed or moved.
    Move,
    /// `online`: it was brought online.
    Online,
    /// `offline`: it was taken offline.
    Offline,
    /// `bind`: a driver took it.
    Bind,
    /// `unbind`: its driver let it go.
    Unbind,
}

impl Action {
    /// Every action, in the kernel's order.
    pub const ALL: [Self; 8] = [
        Self::Add,
        Self::Remove,
        Self::Change,
        Self::Move,
        Self::Online,
        Self::Offline,
        Self::Bind,
        Self::Unbind,
    ];

    /// The word the kernel says it by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Change => "change",
            Self::Move => "move",
            Self::Online => "online",
            Self::Offline => "offline",
            Self::Bind => "bind",
            Self::Unbind => "unbind",
        }
    }

    /// The action `word` names.
    #[must_use]
    pub fn of_word(word: &[u8]) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|action| action.word().as_bytes() == word)
    }
}

/// One announcement of the kernel's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Announcement<'a> {
    /// What happened.
    action: Action,
    /// The device's path under sysfs, `/devices/...`.
    path: &'a [u8],
    /// Its fields, each `KEY=value` and its NUL.
    fields: &'a [u8],
}

impl<'a> Announcement<'a> {
    /// The announcement `said` is: its header, `<action>@<path>` and a NUL,
    /// whose path begins at the root, then fields each with a key, an `=`
    /// and a NUL; none for anything else, such as udev's own messages,
    /// which begin `libudev` and a NUL.
    #[must_use]
    pub fn read(said: &'a [u8]) -> Option<Self> {
        let header_ends = said.iter().position(|byte| *byte == 0)?;
        let (action, path) = split_at_byte(&said[..header_ends], b'@')?;
        let fields = &said[header_ends + 1..];
        let whole = path.starts_with(b"/")
            && (fields.is_empty()
                || (fields.ends_with(&[0])
                    && fields[..fields.len() - 1]
                        .split(|byte| *byte == 0)
                        .all(|field| {
                            field
                                .iter()
                                .position(|byte| *byte == b'=')
                                .is_some_and(|at| at > 0)
                        })));
        whole.then_some(())?;
        Some(Self {
            action: Action::of_word(action)?,
            path,
            fields,
        })
    }

    /// What happened.
    #[must_use]
    pub const fn action(&self) -> Action {
        self.action
    }

    /// The device's path under sysfs, `/devices/...`.
    #[must_use]
    pub const fn path(&self) -> &'a [u8] {
        self.path
    }

    /// The value of the field `key`; none where the announcement has none.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&'a [u8]> {
        self.fields
            .split(|byte| *byte == 0)
            .find_map(|field| field.strip_prefix(key.as_bytes())?.strip_prefix(b"="))
    }

    /// The subsystem of the device, `SUBSYSTEM`: `hwmon`, `usb`.
    #[must_use]
    pub fn subsystem(&self) -> Option<&'a [u8]> {
        self.field("SUBSYSTEM")
    }
}

/// `bytes` split at the first `separator`, which neither part holds.
fn split_at_byte(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|byte| *byte == separator)?;
    Some((&bytes[..at], &bytes[at + 1..]))
}

#[cfg(test)]
mod tests {
    use super::{Action, Announcement};

    /// Verifies: REQ-OBSERVE-5. Technique: syntax. Oracle: specification.
    /// Every production of the kernel's form (`lib/kobject_uevent.c`) --
    /// each action, a header without fields, fields read by their key --
    /// and each mutated once: no NUL, no `@`, a path not from the root, an
    /// action the kernel has not, a field without its key or `=`, the last
    /// field without its NUL, udev's own message.
    #[test]
    fn an_announcement_is_read_in_the_kernel_s_form_alone() {
        let hwmon = b"change@/devices/platform/nct6775.656/hwmon/hwmon2\0ACTION=change\0DEVPATH=/devices/platform/nct6775.656/hwmon/hwmon2\0SUBSYSTEM=hwmon\0NAME=temp1_crit_alarm\0SEQNUM=4212\0";
        let read = Announcement::read(hwmon).expect("the kernel's form");
        assert_eq!(read.action(), Action::Change);
        assert_eq!(read.path(), b"/devices/platform/nct6775.656/hwmon/hwmon2");
        assert_eq!(read.subsystem(), Some(&b"hwmon"[..]));
        assert_eq!(read.field("NAME"), Some(&b"temp1_crit_alarm"[..]));
        assert_eq!(read.field("SEQ"), None);
        assert_eq!(read.field("MISSING"), None);
        for action in Action::ALL {
            let said = format!("{}@/devices/x\0", action.word());
            let read = Announcement::read(said.as_bytes()).expect("each action");
            assert_eq!(read.action(), action);
            assert_eq!(read.subsystem(), None);
        }
        for refused in [
            &b"add@/devices/x"[..],
            b"add/devices/x\0",
            b"add@devices/x\0",
            b"plug@/devices/x\0",
            b"add@/devices/x\0=hwmon\0",
            b"add@/devices/x\0SUBSYSTEM\0",
            b"add@/devices/x\0SUBSYSTEM=hwmon",
            b"libudev\0\xfe\xed\xca\xfe",
            b"",
        ] {
            assert_eq!(Announcement::read(refused), None, "{refused:?}");
        }
    }
}
