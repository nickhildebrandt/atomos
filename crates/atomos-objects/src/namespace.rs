// SPDX-License-Identifier: Apache-2.0

//! The one table of namespaces (decision 0275 point 5 (a), amending 0264;
//! with the draft decision on conflict detection, point 1, roadmap M3.165:
//! `control:` and the full socket key of `listen:`): for each namespace,
//! whether its keys
//! are interfaces -- needed, and met by providers -- owned objects --
//! decided by one resource -- or both.

use std::str::FromStr;

/// A namespace of keys: what a need names, what a resource claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Namespace {
    /// A path in a tree: needed (a unit's program, a script's
    /// interpreter), and claimed by the resource that decides the file.
    Path,
    /// A key inside a file (`path#key`): claimed by a structured edit.
    Key,
    /// A shared object by its soname.
    Soname,
    /// A plugin slot: a registry's family and the key a plugin fills.
    Slot,
    /// A feature of a program's `.note.dlopen`: its owner and its name.
    Feature,
    /// A firmware file, by its name beneath the firmware directory.
    Firmware,
    /// A systemd unit: needed by another, claimed by its definition and
    /// its drop-ins' directives.
    Unit,
    /// A D-Bus name: needed by a program, owned by one service.
    Dbus,
    /// A kernel module: needed by the boot or by another module, and its
    /// loading, options and blocking claimed.
    KernelModule,
    /// An account a unit runs as, and the account a resource declares.
    Account,
    /// A group, likewise.
    Group,
    /// A user identifier.
    Uid,
    /// A group identifier.
    Gid,
    /// A kernel parameter under `/proc/sys`.
    Sysctl,
    /// A parameter of the kernel's command line.
    Cmdline,
    /// A Debian alternative's link.
    Alternative,
    /// A path tmpfiles makes at boot.
    Tmpfiles,
    /// A socket a machine listens on, keyed as the kernel compares two
    /// binds (the draft decision on conflict detection, point 1; roadmap
    /// M3.165).
    Listen,
    /// A package's name: a real package or a virtual one.
    Package,
    /// An exclusive control of state with no file, port or name of its
    /// own: the clock's discipline, a network's DHCP service (the draft
    /// decision on conflict detection, point 1; roadmap M3.165).
    Control,
    /// A credential the keyring hands a unit.
    Credential,
    /// An aggregate's ownership: the accounts, the firewall's ruleset, a
    /// unit's drop-ins (decision 0275 point 4: one owner each).
    Aggregate,
}

atomos_error::error! {
    /// A word that names no namespace.
    #[error("\"{word}\" names no namespace")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoNamespace {
        /// The word.
        pub word: String,
    }
}

impl FromStr for Namespace {
    type Err = NoNamespace;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::EVERY
            .into_iter()
            .find(|namespace| namespace.word() == word)
            .ok_or_else(|| NoNamespace {
                word: word.to_owned(),
            })
    }
}

/// What a namespace's keys are in the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// Interfaces alone: a group of providers a need is met by
    /// (`HasMember`, one of n).
    Interface,
    /// Owned objects alone: what one resource decides exclusively.
    Object,
    /// Both: the same key is needed by one and decided by another.
    Both,
}

impl Namespace {
    /// Every namespace, once, in the table's order.
    pub const EVERY: [Self; 22] = [
        Self::Path,
        Self::Key,
        Self::Soname,
        Self::Slot,
        Self::Feature,
        Self::Firmware,
        Self::Unit,
        Self::Dbus,
        Self::KernelModule,
        Self::Account,
        Self::Group,
        Self::Uid,
        Self::Gid,
        Self::Sysctl,
        Self::Cmdline,
        Self::Alternative,
        Self::Tmpfiles,
        Self::Listen,
        Self::Package,
        Self::Control,
        Self::Credential,
        Self::Aggregate,
    ];

    /// The word a key of the namespace is written with: `path:/usr/bin/env`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Key => "key",
            Self::Soname => "soname",
            Self::Slot => "slot",
            Self::Feature => "feature",
            Self::Firmware => "firmware",
            Self::Unit => "unit",
            Self::Dbus => "dbus",
            Self::KernelModule => "kmod",
            Self::Account => "account",
            Self::Group => "group",
            Self::Uid => "uid",
            Self::Gid => "gid",
            Self::Sysctl => "sysctl",
            Self::Cmdline => "cmdline",
            Self::Alternative => "alternative",
            Self::Tmpfiles => "tmpfiles",
            Self::Listen => "listen",
            Self::Package => "package",
            Self::Control => "control",
            Self::Credential => "credential",
            Self::Aggregate => "aggregate",
        }
    }

    /// The table: what the namespace's keys are.
    #[must_use]
    pub fn role(self) -> Role {
        match self {
            Self::Path
            | Self::Unit
            | Self::Dbus
            | Self::KernelModule
            | Self::Account
            | Self::Group => Role::Both,
            // A package is shared, never claimed: 0275 point 1 lists it
            // among the claimed namespaces, which decision 0264 amends (a
            // resource needs `interface:package:<name>`).
            Self::Soname | Self::Slot | Self::Feature | Self::Firmware | Self::Package => {
                Role::Interface
            }
            Self::Key
            | Self::Uid
            | Self::Gid
            | Self::Sysctl
            | Self::Cmdline
            | Self::Alternative
            | Self::Tmpfiles
            | Self::Listen
            | Self::Control
            | Self::Credential
            | Self::Aggregate => Role::Object,
        }
    }

    /// Whether a need may name a key of the namespace.
    #[must_use]
    pub fn needed(self) -> bool {
        matches!(self.role(), Role::Interface | Role::Both)
    }

    /// Whether a resource may claim a key of the namespace.
    #[must_use]
    pub fn claimed(self) -> bool {
        matches!(self.role(), Role::Object | Role::Both)
    }
}

#[cfg(test)]
mod tests {
    use super::{Namespace, Role};

    #[test]
    fn the_table_says_for_each_namespace_what_its_keys_are() {
        // Oracle: decision 0275's table of namespaces, row by row.
        let table: Vec<(&str, Role)> = Namespace::EVERY
            .into_iter()
            .map(|namespace| (namespace.word(), namespace.role()))
            .collect();
        assert_eq!(
            table,
            [
                ("path", Role::Both),
                ("key", Role::Object),
                ("soname", Role::Interface),
                ("slot", Role::Interface),
                ("feature", Role::Interface),
                ("firmware", Role::Interface),
                ("unit", Role::Both),
                ("dbus", Role::Both),
                ("kmod", Role::Both),
                ("account", Role::Both),
                ("group", Role::Both),
                ("uid", Role::Object),
                ("gid", Role::Object),
                ("sysctl", Role::Object),
                ("cmdline", Role::Object),
                ("alternative", Role::Object),
                ("tmpfiles", Role::Object),
                ("listen", Role::Object),
                ("package", Role::Interface),
                ("control", Role::Object),
                ("credential", Role::Object),
                ("aggregate", Role::Object),
            ]
        );
    }

    #[test]
    fn a_namespace_is_needed_claimed_or_both_as_its_role_says() {
        for namespace in Namespace::EVERY {
            let both = namespace.role() == Role::Both;
            assert_eq!(
                (namespace.needed(), namespace.claimed()),
                match namespace.role() {
                    Role::Interface => (true, false),
                    Role::Object => (false, true),
                    Role::Both => (true, true),
                },
            );
            assert!(both || namespace.needed() != namespace.claimed());
            assert_eq!(namespace.word().parse(), Ok(namespace));
        }
        assert_eq!(
            "port"
                .parse::<Namespace>()
                .map_err(|error| error.to_string()),
            Err("\"port\" names no namespace".to_owned())
        );
    }
}
