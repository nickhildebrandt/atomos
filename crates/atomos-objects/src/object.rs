// SPDX-License-Identifier: Apache-2.0

//! Owned objects: what one resource decides exclusively, or what an
//! aggregate's owner composes from contributions (decision 0275 points 1, 4
//! and 5 (a); the draft decision on conflict detection, point 1, roadmap
//! M3.165) -- each in one namespace of
//! the one table ([`Namespace`]) and in one spelling, so that two spellings
//! of one thing are one object and two claims on it are seen (the review's
//! finding D2).
//!
//! | Object | Text after `object:` |
//! |---|---|
//! | a path | `path:/etc/motd` |
//! | everything at and below a path | `path:/srv/data/` (the root's: `path://`) |
//! | a key inside a file | `key:/usr/lib/os-release#NAME` |
//! | a unit | `unit:nftables.service` |
//! | a directive of a unit, a daemon's or udev's configuration | `unit:nftables.service#Service.ExecStart`, `unit:logind.conf#Login.HandleLidSwitch` |
//! | a bus name on a bus | `dbus:system:org.freedesktop.NetworkManager` |
//! | a kernel module's presence, its options | `kmod:usb_storage`, `kmod:usb_storage#options` |
//! | an account, a group, a membership | `account:kea`, `group:video`, `group:video#alice` |
//! | an identifier | `uid:0`, `gid:100` |
//! | a kernel parameter | `sysctl:net.ipv4.ip_forward` |
//! | a parameter of the kernel's command line | `cmdline:console` |
//! | an alternative | `alternative:editor` |
//! | a path tmpfiles makes | `tmpfiles:/var/lib/kea` |
//! | a socket listened on | `listen:inet:host:tcp/22:[::]` ([`SocketKey`]) |
//! | an exclusive control of state | `control:clock`, `control:dhcpv4@lan` |
//! | a credential a unit is handed | `credential:kea-dhcp4.service#tsig` |
//! | an aggregate's ownership | `aggregate:accounts`, `aggregate:drop-ins:nftables.service` |
//!
//! An object can be of the locked core ([`Core`], the owner's CD-F5 (b),
//! 2026-12-22): no declaration displaces it, not even with an
//! acknowledgement. Which objects the core holds is the draft decision on
//! conflict detection's to record (roadmap M3.165) and conflictalgebra's to
//! judge by; this module gives them the mark.

use std::collections::BTreeSet;
use std::fmt;

use crate::name::{
    BusName, DirectiveName, Invalid, ModuleName, Name, ParameterName, SectionName, SysctlKey,
    UnitName,
};
use crate::namespace::Namespace;
use crate::number::decimal;
use crate::path::{NormalPath, TreePath};
use crate::socket::SocketKey;

/// The bus a D-Bus name is owned on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bus {
    /// The system bus.
    System,
    /// A person's session bus.
    Session,
}

impl Bus {
    /// Every bus, once.
    pub const EVERY: [Self; 2] = [Self::System, Self::Session];

    /// The word a text writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Session => "session",
        }
    }
}

/// A D-Bus name on its bus.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DbusName {
    /// The bus.
    pub bus: Bus,
    /// The well-known name.
    pub name: BusName,
}

impl DbusName {
    /// The name `text` spells: `<bus>:<name>`.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that names no bus or no well-known name.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let (bus, name) = text.split_once(':').unwrap_or_default();
        let bus = Bus::EVERY
            .into_iter()
            .find(|candidate| candidate.word() == bus)
            .ok_or(Invalid {
                what: "D-Bus name on its bus",
                why: "it names neither the system bus nor the session bus",
            })?;
        Ok(Self {
            bus,
            name: BusName::read(name)?,
        })
    }
}

impl fmt::Display for DbusName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.bus.word(), self.name)
    }
}

/// What a drop-in changes: a unit, a systemd daemon's configuration or a
/// udev link file -- each a file in systemd's unit syntax with a drop-in
/// directory beside it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropInTarget {
    /// A unit: `/etc/systemd/system/<unit>.d/`.
    Unit(UnitName),
    /// A systemd daemon's configuration, by its name without `.conf`
    /// (`logind`): `/etc/systemd/<name>.conf.d/`.
    Daemon(Name),
    /// A udev link file, by its name without `.link` (`99-default`):
    /// `/etc/systemd/network/<name>.link.d/`.
    UdevLink(Name),
}

impl DropInTarget {
    /// The target `text` names by its file's name: `nftables.service`,
    /// `logind.conf`, `99-default.link`.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a name that is none of these.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        if let Some(daemon) = text.strip_suffix(".conf") {
            Ok(Self::Daemon(Name::read(daemon)?))
        } else if let Some(link) = text.strip_suffix(".link") {
            Ok(Self::UdevLink(Name::read(link)?))
        } else {
            Ok(Self::Unit(UnitName::read(text)?))
        }
    }

    /// The directory its drop-ins are written to.
    #[must_use]
    pub fn directory(&self) -> NormalPath {
        let text = match self {
            Self::Unit(unit) => format!("/etc/systemd/system/{unit}.d"),
            Self::Daemon(name) => format!("/etc/systemd/{name}.conf.d"),
            Self::UdevLink(name) => format!("/etc/systemd/network/{name}.link.d"),
        };
        NormalPath::from(TreePath::built(text))
    }

    /// The target whose drop-in directory ([`Self::directory`]) holds the
    /// file at `path`: none for a path in no such directory -- a place the
    /// drop-in kind owns, which no plain file is written to (Q-099).
    #[must_use]
    pub fn holding(path: &NormalPath) -> Option<Self> {
        let (directory, _) = path.text().rsplit_once('/')?;
        let (_, name) = directory.rsplit_once('/')?;
        let target = Self::read(name.strip_suffix(".d")?).ok()?;
        (target.directory().text() == directory).then_some(target)
    }
}

impl fmt::Display for DropInTarget {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unit(unit) => write!(formatter, "{unit}"),
            Self::Daemon(name) => write!(formatter, "{name}.conf"),
            Self::UdevLink(name) => write!(formatter, "{name}.link"),
        }
    }
}

/// What is decided of a kernel module, each an object of its own (the
/// review's finding D4: loading a module and giving it options do not
/// contradict; loading and blocking one do).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aspect {
    /// Whether it is loaded at boot or blocked.
    Presence,
    /// The options it is loaded with.
    Options,
}

/// An aggregate: what one owner composes from typed contributions
/// (decision 0275 point 4, as Guix's service extensions compose).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Aggregate {
    /// The accounts databases: passwd, group, shadow, gshadow.
    Accounts,
    /// The keyring's table of the credentials it hands units.
    Credentials,
    /// The firewall's ruleset.
    Firewall,
    /// The drop-ins of one unit or configuration.
    DropIns(DropInTarget),
    /// The units whose failure fails the boot's assessment.
    BootAssessment,
    /// The kernel's command line.
    Cmdline,
    /// The PAM stacks.
    Pam,
    /// The name service switch's configuration.
    Nsswitch,
    /// Unbound's configuration fragments.
    UnboundFragments,
    /// The system bus's policy, which its broker compiles from every file
    /// of its directories (roadmap M22.37).
    BusPolicy,
}

impl Aggregate {
    /// The aggregate `text` names.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that names none.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        Ok(match text {
            "accounts" => Self::Accounts,
            "credentials" => Self::Credentials,
            "firewall" => Self::Firewall,
            "boot-assessment" => Self::BootAssessment,
            "cmdline" => Self::Cmdline,
            "pam" => Self::Pam,
            "nsswitch" => Self::Nsswitch,
            "unbound-fragments" => Self::UnboundFragments,
            "bus-policy" => Self::BusPolicy,
            _ => match text.strip_prefix("drop-ins:") {
                Some(target) => Self::DropIns(DropInTarget::read(target)?),
                None => {
                    return Err(Invalid {
                        what: "aggregate",
                        why: "it names no aggregate",
                    });
                }
            },
        })
    }

    /// Whether a contribution to the aggregate can be at `object`: the
    /// accounts' at an account, a group, a membership or an identifier,
    /// the credentials' at a credential, the firewall's at a socket, a
    /// target's drop-ins at its directives, the boot assessment's at a
    /// unit and the command line's at a parameter. The PAM stacks,
    /// nsswitch and Unbound's fragments take contributions of kinds their
    /// rows add.
    #[must_use]
    pub fn holds(&self, object: &Object) -> bool {
        match (self, object) {
            (
                Self::Accounts,
                Object::Account(_)
                | Object::Group(_)
                | Object::Member { .. }
                | Object::Uid(_)
                | Object::Gid(_),
            )
            | (Self::Credentials, Object::Credential { .. })
            | (Self::Firewall, Object::Listen(_))
            | (Self::BootAssessment, Object::Unit(_))
            | (Self::Cmdline, Object::Cmdline(_)) => true,
            (Self::DropIns(target), Object::Directive { target: of, .. }) => target == of,
            _ => false,
        }
    }
}

impl fmt::Display for Aggregate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Accounts => "accounts",
            Self::Credentials => "credentials",
            Self::Firewall => "firewall",
            Self::DropIns(target) => return write!(formatter, "drop-ins:{target}"),
            Self::BootAssessment => "boot-assessment",
            Self::Cmdline => "cmdline",
            Self::Pam => "pam",
            Self::Nsswitch => "nsswitch",
            Self::UnboundFragments => "unbound-fragments",
            Self::BusPolicy => "bus-policy",
        })
    }
}

/// An owned object (decision 0275 points 1 and 5 (a)), in the one spelling
/// its types hold.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Object {
    /// A path of the system tree: a file, a directory, a link.
    Path(NormalPath),
    /// A path and everything below it: what a directory that holds nothing
    /// else claims (the review's finding D2, containment).
    Subtree(NormalPath),
    /// A key inside a file, which a structured edit sets.
    Key {
        /// The file.
        path: NormalPath,
        /// The key, in the file's own format.
        key: Name,
    },
    /// A unit's definition.
    Unit(UnitName),
    /// One directive of a unit, a daemon's configuration or a udev link
    /// file, which a drop-in sets.
    Directive {
        /// What it is a directive of.
        target: DropInTarget,
        /// Its section.
        section: SectionName,
        /// The directive.
        directive: DirectiveName,
    },
    /// A D-Bus name's ownership on its bus.
    Dbus(DbusName),
    /// A kernel module's presence or its options.
    KernelModule {
        /// The module.
        name: ModuleName,
        /// What of it.
        aspect: Aspect,
    },
    /// An account.
    Account(Name),
    /// A group.
    Group(Name),
    /// An account's membership in a group (the review's finding D4: one
    /// module adding a person to `video` and another another person are no
    /// contradiction).
    Member {
        /// The group.
        group: Name,
        /// The account.
        account: Name,
    },
    /// A user identifier.
    Uid(u32),
    /// A group identifier.
    Gid(u32),
    /// A kernel parameter.
    Sysctl(SysctlKey),
    /// A parameter of the kernel's command line.
    Cmdline(ParameterName),
    /// An alternative's link (decision 0275 point 2).
    Alternative(Name),
    /// A path tmpfiles makes at boot.
    Tmpfiles(NormalPath),
    /// A socket listened on.
    Listen(SocketKey),
    /// An exclusive control of state that has no file, port or name of its
    /// own: the clock's discipline, a network's `DHCPv4` service
    /// (`dhcpv4@lan`) -- the draft decision on conflict detection, point 1
    /// (roadmap M3.165).
    Control(Name),
    /// A credential the keyring hands a unit.
    Credential {
        /// The unit.
        unit: UnitName,
        /// The credential's name.
        name: Name,
    },
    /// An aggregate's ownership: one owner composes it.
    Aggregate(Aggregate),
}

impl Object {
    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> Namespace {
        match self {
            Self::Path(_) | Self::Subtree(_) => Namespace::Path,
            Self::Key { .. } => Namespace::Key,
            Self::Unit(_) | Self::Directive { .. } => Namespace::Unit,
            Self::Dbus(_) => Namespace::Dbus,
            Self::KernelModule { .. } => Namespace::KernelModule,
            Self::Account(_) => Namespace::Account,
            Self::Group(_) | Self::Member { .. } => Namespace::Group,
            Self::Uid(_) => Namespace::Uid,
            Self::Gid(_) => Namespace::Gid,
            Self::Sysctl(_) => Namespace::Sysctl,
            Self::Cmdline(_) => Namespace::Cmdline,
            Self::Alternative(_) => Namespace::Alternative,
            Self::Tmpfiles(_) => Namespace::Tmpfiles,
            Self::Listen(_) => Namespace::Listen,
            Self::Control(_) => Namespace::Control,
            Self::Credential { .. } => Namespace::Credential,
            Self::Aggregate(_) => Namespace::Aggregate,
        }
    }

    /// Whether a claim on this object is a claim on `other` too: an object
    /// includes itself, a path every key inside its file, a subtree every
    /// path, subtree and key at or below its prefix (containment, the
    /// review's finding D2; a subtree at a link of the root reaches as far
    /// as the directory it leads to, [`NormalPath::led_to`]), and a kernel parameter's glob every parameter
    /// it matches ([`SysctlKey::includes`]): `sysctl.d(5)` lets an explicit
    /// key win over a glob, so the two contradict rather than one silently
    /// weakening the other.
    #[must_use]
    pub fn includes(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Subtree(prefix), Self::Subtree(path)) => {
                path.within(prefix) || path.led_to().within(prefix)
            }
            (Self::Subtree(prefix), Self::Path(path) | Self::Key { path, .. }) => {
                path.within(prefix)
            }
            (Self::Path(file), Self::Key { path, .. }) => file == path,
            (Self::Sysctl(pattern), Self::Sysctl(key)) => pattern.includes(key),
            _ => self == other,
        }
    }

    /// The object `text` spells: its namespace's word, `:` and its key.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that spells no object.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let refused = |why| Invalid {
            what: "object",
            why,
        };
        let (word, key) = text
            .split_once(':')
            .ok_or_else(|| refused("it names no namespace"))?;
        let namespace = word
            .parse::<Namespace>()
            .ok()
            .filter(|namespace| namespace.claimed())
            .ok_or_else(|| refused("no namespace of objects is so named"))?;
        let path = |text: &str| {
            NormalPath::read(text).map_err(|error| Invalid {
                what: "path",
                why: error.why,
            })
        };
        let pair = || {
            key.rsplit_once('#')
                .filter(|(before, after)| !before.is_empty() && !after.is_empty())
                .ok_or_else(|| refused("it is not <name>#<key>"))
        };
        Ok(match namespace {
            Namespace::Path => match key.strip_suffix('/') {
                None | Some("") => Self::Path(path(key)?),
                Some("/") => Self::Subtree(path("/")?),
                Some(prefix) => Self::Subtree(path(prefix)?),
            },
            Namespace::Key => {
                let (file, name) = pair()?;
                Self::Key {
                    path: path(file)?,
                    key: Name::read(name)?,
                }
            }
            Namespace::Unit => match key.split_once('#') {
                None => Self::Unit(UnitName::read(key)?),
                Some((target, rest)) => {
                    let (section, directive) = rest
                        .split_once('.')
                        .ok_or_else(|| refused("a directive is not <Section>.<Directive>"))?;
                    Self::Directive {
                        target: DropInTarget::read(target)?,
                        section: SectionName::read(section)?,
                        directive: DirectiveName::read(directive)?,
                    }
                }
            },
            Namespace::Dbus => Self::Dbus(DbusName::read(key)?),
            Namespace::KernelModule => match key.split_once('#') {
                None => Self::KernelModule {
                    name: ModuleName::read(key)?,
                    aspect: Aspect::Presence,
                },
                Some((name, "options")) => Self::KernelModule {
                    name: ModuleName::read(name)?,
                    aspect: Aspect::Options,
                },
                Some(_) => return Err(refused("a kernel module's aspect is not options")),
            },
            Namespace::Account => Self::Account(Name::read(key)?),
            Namespace::Group => match key.split_once('#') {
                None => Self::Group(Name::read(key)?),
                Some((group, account)) => Self::Member {
                    group: Name::read(group)?,
                    account: Name::read(account)?,
                },
            },
            Namespace::Uid | Namespace::Gid => {
                let identifier = decimal(key).ok_or_else(|| {
                    refused("an identifier is no number in decimal without a leading zero")
                })?;
                if namespace == Namespace::Uid {
                    Self::Uid(identifier)
                } else {
                    Self::Gid(identifier)
                }
            }
            Namespace::Sysctl => Self::Sysctl(SysctlKey::read(key)?),
            Namespace::Cmdline => Self::Cmdline(ParameterName::read(key)?),
            Namespace::Alternative => Self::Alternative(Name::read(key)?),
            Namespace::Tmpfiles => Self::Tmpfiles(path(key)?),
            Namespace::Listen => Self::Listen(SocketKey::read(key)?),
            Namespace::Control => Self::Control(Name::read(key)?),
            Namespace::Credential => {
                let (unit, name) = pair()?;
                Self::Credential {
                    unit: UnitName::read(unit)?,
                    name: Name::read(name)?,
                }
            }
            // `claimed` leaves the aggregates alone among the namespaces
            // not matched above.
            _ => Self::Aggregate(Aggregate::read(key)?),
        })
    }
}

impl fmt::Display for Object {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let word = self.namespace().word();
        match self {
            Self::Path(path) | Self::Tmpfiles(path) => write!(formatter, "{word}:{path}"),
            Self::Subtree(path) if path.text() == "/" => write!(formatter, "{word}://"),
            Self::Subtree(path) => write!(formatter, "{word}:{path}/"),
            Self::Key { path, key } => write!(formatter, "{word}:{path}#{key}"),
            Self::Unit(unit) => write!(formatter, "{word}:{unit}"),
            Self::Directive {
                target,
                section,
                directive,
            } => write!(formatter, "{word}:{target}#{section}.{directive}"),
            Self::Dbus(name) => write!(formatter, "{word}:{name}"),
            Self::KernelModule { name, aspect } => match aspect {
                Aspect::Presence => write!(formatter, "{word}:{name}"),
                Aspect::Options => write!(formatter, "{word}:{name}#options"),
            },
            Self::Account(name)
            | Self::Group(name)
            | Self::Alternative(name)
            | Self::Control(name) => {
                write!(formatter, "{word}:{name}")
            }
            Self::Member { group, account } => write!(formatter, "{word}:{group}#{account}"),
            Self::Uid(identifier) | Self::Gid(identifier) => {
                write!(formatter, "{word}:{identifier}")
            }
            Self::Sysctl(key) => write!(formatter, "{word}:{key}"),
            Self::Cmdline(name) => write!(formatter, "{word}:{name}"),
            Self::Listen(key) => write!(formatter, "{word}:{key}"),
            Self::Credential { unit, name } => write!(formatter, "{word}:{unit}#{name}"),
            Self::Aggregate(aggregate) => write!(formatter, "{word}:{aggregate}"),
        }
    }
}

/// An exclusive control of one network (decision 0276 point 1, as the
/// owner's CD-F6 (a) of 2026-12-22 has it judged over every machine of a
/// project on the network, roadmap M3.172): what one holder serves its
/// clients, spelled `control:<control>@<network>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkControl {
    /// Its `DHCPv4` service (RFC 2131).
    Dhcpv4,
    /// Its `DHCPv6` service (RFC 8415).
    Dhcpv6,
    /// Its router advertisements (RFC 4861).
    RouterAdvertisements,
    /// Its DNS service: the resolver its clients are told, which answers
    /// its names.
    Dns,
    /// Its time service: the server its clients are told.
    Ntp,
    /// Its multicast DNS passed on from and to other networks.
    MdnsReflection,
}

impl NetworkControl {
    /// Every control of a network, once.
    pub const EVERY: [Self; 6] = [
        Self::Dhcpv4,
        Self::Dhcpv6,
        Self::RouterAdvertisements,
        Self::Dns,
        Self::Ntp,
        Self::MdnsReflection,
    ];

    /// The word its object is spelled with, before `@`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Dhcpv4 => "dhcpv4",
            Self::Dhcpv6 => "dhcpv6",
            Self::RouterAdvertisements => "router-advertisements",
            Self::Dns => "dns",
            Self::Ntp => "ntp",
            Self::MdnsReflection => "mdns-reflection",
        }
    }

    /// The object of this control on the network `network`:
    /// `control:<word>@<network>`.
    ///
    /// # Errors
    ///
    /// [`Invalid`] where `network` is no name of the vocabulary ([`Name`]):
    /// empty, too long, or with a character a name may not hold.
    pub fn on(self, network: &str) -> Result<Object, Invalid> {
        Name::read(&format!("{}@{network}", self.word())).map(Object::Control)
    }
}

/// Whether an object may be displaced: a contradiction over a displaceable
/// object has two ways out (the person drops their part, or switches atomos's
/// off and acknowledges that), one over a locked object only the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Lock {
    /// Displaceable with an acknowledgement.
    Displaceable,
    /// Of the locked core: never displaced.
    Locked,
}

/// The locked core: the objects no declaration displaces, everything one
/// of them includes (a locked `path:/boot/` locks every path below
/// `/boot`), and everything that includes one of them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Core {
    objects: BTreeSet<Object>,
}

impl Core {
    /// The core of `objects`; none, by default.
    #[must_use]
    pub fn new(objects: impl IntoIterator<Item = Object>) -> Self {
        Self {
            objects: objects.into_iter().collect(),
        }
    }

    /// The locked core atomos marks (decision 0276 point 9), the one list
    /// every judgement reads -- the configuration's of a file's claims, the
    /// catalogue's of a machine's declarations --, each object with its
    /// reason:
    ///
    /// - `path:/etc/atomos/time.yaml` and `control:clock`, the time
    ///   service's configuration and the clock's discipline: the machine's
    ///   own authenticated time, on which update trust and certificate
    ///   checks rest (item 1);
    /// - `path:/etc/atomos-firewall/declaration.json` and
    ///   `aggregate:firewall`, the firewall's declaration -- the ruleset its
    ///   owner loads -- and its aggregate: a part of the base replaced would
    ///   leave rules atomos composes beside rules it does not know (item 4;
    ///   the base replaced whole is the one displacement the core allows, by
    ///   a declaration of its own, which waits -- roadmap M3.169 built the
    ///   stand-down of atomos's files alone);
    /// - `path:/efi/`, the EFI system partition: the boot chain and Secure
    ///   Boot, the host's sealed keys and the pools' record beside them (the
    ///   core's first item);
    /// - `kmod:zfs`, the ZFS kernel module's presence: signed by the release
    ///   beside the kernel, part of the Secure Boot chain (item 7).
    ///
    /// Built of its parts rather than read, so that no misspelling can drop
    /// an object at run time: a test holds each to its one spelling.
    #[must_use]
    pub fn atomos() -> Self {
        let path = |text: &str| NormalPath::from(TreePath::built(text.to_owned()));
        Self::new([
            Object::Path(path("/etc/atomos/time.yaml")),
            Object::Control(Name::built("clock")),
            Object::Path(path("/etc/atomos-firewall/declaration.json")),
            Object::Aggregate(Aggregate::Firewall),
            Object::Subtree(path("/efi")),
            Object::KernelModule {
                name: ModuleName::built("zfs"),
                aspect: Aspect::Presence,
            },
        ])
    }

    /// The objects marked, each once.
    #[must_use]
    pub const fn objects(&self) -> &BTreeSet<Object> {
        &self.objects
    }

    /// The mark `object` carries: locked if an object of the core includes
    /// it, or it includes one -- a claim on `path://` displaces everything
    /// below the root, the core's objects among it.
    #[must_use]
    pub fn lock(&self, object: &Object) -> Lock {
        if self
            .objects
            .iter()
            .any(|locked| locked.includes(object) || object.includes(locked))
        {
            Lock::Locked
        } else {
            Lock::Displaceable
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{NetworkControl, Object};

    /// Verifies: REQ-RESOURCE-64. Technique: exhaustive over the six
    /// controls of a network. Oracle: specification (decision 0276 point 1,
    /// `dhcpv4@<net>`, `dhcpv6@`, `router-advertisements@`, `dns@`, `ntp@`,
    /// `mdns-reflection@`) -- each spelled `control:<word>@<network>`, read
    /// back by the one reader as itself, and no two alike.
    #[test]
    fn a_network_s_controls_are_spelled_as_the_decision_names_them() {
        // Each read: none dropped, as the six below say.
        let spelled: Vec<String> = NetworkControl::EVERY
            .into_iter()
            .filter_map(|control| control.on("lan").ok())
            .map(|object| {
                let text = object.to_string();
                assert_eq!(Object::read(&text).ok(), Some(object), "{text}");
                text
            })
            .collect();
        assert_eq!(
            spelled,
            [
                "control:dhcpv4@lan",
                "control:dhcpv6@lan",
                "control:router-advertisements@lan",
                "control:dns@lan",
                "control:ntp@lan",
                "control:mdns-reflection@lan",
            ]
        );
    }

    /// Verifies: REQ-RESOURCE-64. Technique: partition -- a network's name
    /// the vocabulary holds, and one it does not. Oracle: specification
    /// (`Name`'s set of characters): another network is another object, and
    /// a name with a space names none.
    #[test]
    fn a_control_of_one_network_is_not_another_s_and_needs_a_name() {
        assert_ne!(
            NetworkControl::Dhcpv4.on("lan").ok(),
            NetworkControl::Dhcpv4.on("guests").ok()
        );
        assert_ne!(
            NetworkControl::Dhcpv4.on("lan").ok(),
            NetworkControl::Dhcpv6.on("lan").ok()
        );
        assert!(NetworkControl::Dns.on("a lan").is_err());
    }
}
