// SPDX-License-Identifier: Apache-2.0

//! The policy as atomos holds it: statements of the part of CIL atomos
//! writes, each under the reason it is in the policy.
//!
//! What a policy atomos writes may not hold has no value here: no
//! permissive type, no boolean or tunable, no `typeneveraudit`, `deny` or
//! `dontaudit` (selinuxhardening §1-§3), and none of CIL's conveniences a
//! Rust builder replaces -- blocks, macros, aliases, class maps, named
//! levels. A statement no block writes yet is added here, with its text and
//! its reading, by the block that first writes it.

use std::collections::{BTreeMap, BTreeSet};

use crate::constraint::{Constraint, Subject, Transition};
use crate::name::{
    FilePattern, FileSystemName, FileSystemPath, Invalid, Name, NameList, NameSet, ObjectName,
    Permissions, Reason,
};

/// A policy capability, by the names libsepol 3.12.2 knows
/// (`polcap_names`, src/polcaps.c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// `network_peer_controls`.
    NetworkPeerControls,
    /// `open_perms`.
    OpenPermissions,
    /// `extended_socket_class`.
    ExtendedSocketClass,
    /// `always_check_network`.
    AlwaysCheckNetwork,
    /// `cgroup_seclabel`.
    CgroupLabel,
    /// `nnp_nosuid_transition`.
    NoNewPrivilegesTransition,
    /// `genfs_seclabel_symlinks`.
    GenfsLabelSymlinks,
    /// `ioctl_skip_cloexec`.
    IoctlSkipCloseOnExec,
    /// `userspace_initial_context`.
    UserspaceInitialContext,
    /// `netlink_xperm`.
    NetlinkExtendedPermissions,
    /// `netif_wildcard`.
    InterfaceWildcard,
    /// `genfs_seclabel_wildcard`.
    GenfsLabelWildcard,
    /// `functionfs_seclabel`.
    FunctionfsLabel,
    /// `memfd_class`.
    MemfdClass,
    /// `bpf_token_perms`.
    BpfTokenPermissions,
}

impl Capability {
    /// Every capability, in the order of [`Capability`].
    pub const ALL: [Self; 15] = [
        Self::NetworkPeerControls,
        Self::OpenPermissions,
        Self::ExtendedSocketClass,
        Self::AlwaysCheckNetwork,
        Self::CgroupLabel,
        Self::NoNewPrivilegesTransition,
        Self::GenfsLabelSymlinks,
        Self::IoctlSkipCloseOnExec,
        Self::UserspaceInitialContext,
        Self::NetlinkExtendedPermissions,
        Self::InterfaceWildcard,
        Self::GenfsLabelWildcard,
        Self::FunctionfsLabel,
        Self::MemfdClass,
        Self::BpfTokenPermissions,
    ];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::NetworkPeerControls => "network_peer_controls",
            Self::OpenPermissions => "open_perms",
            Self::ExtendedSocketClass => "extended_socket_class",
            Self::AlwaysCheckNetwork => "always_check_network",
            Self::CgroupLabel => "cgroup_seclabel",
            Self::NoNewPrivilegesTransition => "nnp_nosuid_transition",
            Self::GenfsLabelSymlinks => "genfs_seclabel_symlinks",
            Self::IoctlSkipCloseOnExec => "ioctl_skip_cloexec",
            Self::UserspaceInitialContext => "userspace_initial_context",
            Self::NetlinkExtendedPermissions => "netlink_xperm",
            Self::InterfaceWildcard => "netif_wildcard",
            Self::GenfsLabelWildcard => "genfs_seclabel_wildcard",
            Self::FunctionfsLabel => "functionfs_seclabel",
            Self::MemfdClass => "memfd_class",
            Self::BpfTokenPermissions => "bpf_token_perms",
        }
    }
}

/// The categories of a level: some named, or a run of them in the
/// category order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Categories {
    /// These, each named.
    Each(NameSet),
    /// From the first to the last, in the category order (`range`).
    Run {
        /// The first.
        first: Name,
        /// The last.
        last: Name,
    },
}

/// A level: a sensitivity and the categories it holds, if any.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Level {
    /// The sensitivity.
    pub sensitivity: Name,
    /// Its categories; none for the level alone.
    pub categories: Option<Categories>,
}

/// A range of levels, from the low (current) to the high (clearance).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Range {
    /// The low level.
    pub low: Level,
    /// The high level.
    pub high: Level,
}

/// A security context: user, role, type and range. A policy is always MLS
/// (05-cilbinary), so a context always has its range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Context {
    /// The `SELinux` user.
    pub user: Name,
    /// The role.
    pub role: Name,
    /// The type.
    pub kind: Name,
    /// The range.
    pub range: Range,
}

/// The target of a rule: a named type or attribute, or each source type
/// itself.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// This type or attribute.
    Named(Name),
    /// Each source type as its own target (`self`).
    Itself,
}

/// What an access rule does with the access it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Access {
    /// Grants it (`allow`).
    Allow,
    /// Records it in the audit log when it is granted (`auditallow`).
    AuditAllow,
    /// States that no rule grants it, proven at build (`neverallow`).
    NeverAllow,
}

impl Access {
    /// Every kind, in the order of [`Access`].
    pub const ALL: [Self; 3] = [Self::Allow, Self::AuditAllow, Self::NeverAllow];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::AuditAllow => "auditallow",
            Self::NeverAllow => "neverallow",
        }
    }
}

/// The kind of file a file context applies to (`file_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileKind {
    /// Any kind.
    Any,
    /// A regular file.
    File,
    /// A directory.
    Directory,
    /// A character device.
    Character,
    /// A block device.
    Block,
    /// A socket.
    Socket,
    /// A named pipe.
    Pipe,
    /// A symbolic link.
    Symlink,
}

impl FileKind {
    /// Every kind, in the order of [`FileKind`].
    pub const ALL: [Self; 8] = [
        Self::Any,
        Self::File,
        Self::Directory,
        Self::Character,
        Self::Block,
        Self::Socket,
        Self::Pipe,
        Self::Symlink,
    ];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::File => "file",
            Self::Directory => "dir",
            Self::Character => "char",
            Self::Block => "block",
            Self::Socket => "socket",
            Self::Pipe => "pipe",
            Self::Symlink => "symlink",
        }
    }
}

/// How a file system's files are labelled by `fsuse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Labelling {
    /// From each file's `security.selinux` attribute (`xattr`).
    Attribute,
    /// From the task that creates it (`task`): pipes, sockets.
    Task,
    /// From the creating task and the file system's type by a transition
    /// (`trans`): pseudo-terminals, tmpfs.
    Transition,
}

impl Labelling {
    /// Every way, in the order of [`Labelling`].
    pub const ALL: [Self; 3] = [Self::Attribute, Self::Task, Self::Transition];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Attribute => "xattr",
            Self::Task => "task",
            Self::Transition => "trans",
        }
    }
}

/// A transport protocol a port is labelled for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// DCCP.
    Dccp,
    /// SCTP.
    Sctp,
}

impl Protocol {
    /// Every protocol, in the order of [`Protocol`].
    pub const ALL: [Self; 4] = [Self::Tcp, Self::Udp, Self::Dccp, Self::Sctp];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Dccp => "dccp",
            Self::Sctp => "sctp",
        }
    }
}

/// One port, or a range of them from the first to the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ports {
    first: u16,
    last: u16,
}

impl Ports {
    /// The one port `port`.
    #[must_use]
    pub fn one(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    /// The ports from `first` to `last`.
    ///
    /// # Errors
    ///
    /// [`Invalid::Backwards`] when `first` is above `last`.
    pub fn range(first: u16, last: u16) -> Result<Self, Invalid> {
        if first > last {
            return Err(Invalid::Backwards { first, last });
        }
        Ok(Self { first, last })
    }

    /// The first port.
    #[must_use]
    pub fn first(self) -> u16 {
        self.first
    }

    /// The last port: the first for one port.
    #[must_use]
    pub fn last(self) -> u16 {
        self.last
    }
}

/// One statement of a policy.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Statement {
    /// A class and its own permissions, in the order that gives them their
    /// bits (`class`); none where its common holds them all.
    Class {
        /// The class.
        name: Name,
        /// Its own permissions; none where its common holds them all.
        permissions: Option<Permissions>,
    },
    /// Permissions shared by classes (`common`).
    Common {
        /// The common.
        name: Name,
        /// Its permissions.
        permissions: Permissions,
    },
    /// A class given a common's permissions (`classcommon`).
    ClassCommon {
        /// The class.
        class: Name,
        /// The common.
        common: Name,
    },
    /// The order of the classes (`classorder`).
    ClassOrder(NameList),
    /// An initial security identifier (`sid`).
    Sid(Name),
    /// The order of the initial security identifiers (`sidorder`).
    SidOrder(NameList),
    /// The context of an initial security identifier (`sidcontext`).
    SidContext {
        /// The identifier.
        sid: Name,
        /// Its context.
        context: Context,
    },
    /// A policy capability turned on (`policycap`).
    PolicyCapability(Capability),
    /// A type (`type`).
    Type(Name),
    /// A type attribute (`typeattribute`).
    TypeAttribute(Name),
    /// Members of a type attribute (`typeattributeset`): types and
    /// attributes, named.
    TypeAttributeSet {
        /// The attribute.
        attribute: Name,
        /// Its members.
        members: NameSet,
    },
    /// A role (`role`).
    Role(Name),
    /// A type a role may hold (`roletype`).
    RoleType {
        /// The role.
        role: Name,
        /// The type or attribute.
        kind: Name,
    },
    /// An `SELinux` user (`user`).
    User(Name),
    /// A role a user may hold (`userrole`).
    UserRole {
        /// The user.
        user: Name,
        /// The role.
        role: Name,
    },
    /// A user's default level (`userlevel`).
    UserLevel {
        /// The user.
        user: Name,
        /// The level.
        level: Level,
    },
    /// A user's range (`userrange`).
    UserRange {
        /// The user.
        user: Name,
        /// The range.
        range: Range,
    },
    /// A sensitivity (`sensitivity`).
    Sensitivity(Name),
    /// The order of the sensitivities, lowest first (`sensitivityorder`).
    SensitivityOrder(NameList),
    /// A category (`category`).
    Category(Name),
    /// The order of the categories (`categoryorder`).
    CategoryOrder(NameList),
    /// Categories a sensitivity may be given (`sensitivitycategory`).
    SensitivityCategory {
        /// The sensitivity.
        sensitivity: Name,
        /// The categories.
        categories: Categories,
    },
    /// An access rule: `allow`, `auditallow` or `neverallow`.
    Access {
        /// What it does.
        access: Access,
        /// The source type or attribute.
        source: Name,
        /// The target.
        target: Target,
        /// The class.
        class: Name,
        /// The permissions of the class it names.
        permissions: NameSet,
    },
    /// The type a new object or process is given (`typetransition`).
    TypeTransition {
        /// The creating type or attribute.
        source: Name,
        /// The type it creates in, or execs.
        target: Target,
        /// The class of what is created.
        class: Name,
        /// The new file's name, for a transition by name.
        object: Option<ObjectName>,
        /// The type given.
        result: Name,
    },
    /// The range a new object or process is given (`rangetransition`).
    RangeTransition {
        /// The creating type or attribute.
        source: Name,
        /// The target type or attribute.
        target: Name,
        /// The class.
        class: Name,
        /// The range given.
        range: Range,
    },
    /// A constraint on permissions by the contexts' levels and types
    /// (`mlsconstrain`).
    MlsConstrain {
        /// The class.
        class: Name,
        /// The permissions it constrains.
        permissions: NameSet,
        /// What must hold.
        constraint: Constraint<Subject>,
    },
    /// A constraint on changing a file's context (`mlsvalidatetrans`).
    MlsValidateTransition {
        /// The class.
        class: Name,
        /// What must hold.
        constraint: Constraint<Transition>,
    },
    /// The context of the files a pattern matches (`filecon`).
    FileContext {
        /// The pattern over a path.
        pattern: FilePattern,
        /// The kind of file.
        kind: FileKind,
        /// Their context.
        context: Context,
    },
    /// How a file system's files are labelled (`fsuse`).
    FileSystemUse {
        /// The way.
        labelling: Labelling,
        /// The file system, as the kernel names its type.
        file_system: FileSystemName,
        /// The context the way starts from.
        context: Context,
    },
    /// The context of a file system's files below a path, for one that
    /// stores none (`genfscon`).
    GenericFileSystemContext {
        /// The file system.
        file_system: FileSystemName,
        /// The path in it.
        path: FileSystemPath,
        /// The kind of file; [`FileKind::Any`], every kind, is written as
        /// no kind.
        kind: FileKind,
        /// The context.
        context: Context,
    },
    /// The context of a port or of a range of ports (`portcon`).
    PortContext {
        /// The protocol.
        protocol: Protocol,
        /// The ports.
        ports: Ports,
        /// Their context.
        context: Context,
    },
}

/// A policy, or a part of one: its statements, grouped under the reason
/// each is in it, a reason's statements in one order. The same statement
/// under two reasons is held under both: each says why it is there
/// ([`Policy::whole_text`] prints it once).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    parts: BTreeMap<Reason, BTreeSet<Statement>>,
}

impl Policy {
    /// A policy with nothing in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// `statement` added, for `reason`.
    pub fn insert(&mut self, reason: Reason, statement: Statement) {
        self.parts.entry(reason).or_default().insert(statement);
    }

    /// `statements` added, for `reason`; none adds no part.
    pub(crate) fn extend(&mut self, reason: Reason, statements: BTreeSet<Statement>) {
        if !statements.is_empty() {
            self.parts.entry(reason).or_default().extend(statements);
        }
    }

    /// Everything `other` holds, added.
    pub fn merge(&mut self, other: Self) {
        for (reason, statements) in other.parts {
            self.parts.entry(reason).or_default().extend(statements);
        }
    }

    /// The reasons and their statements, in their order.
    pub fn parts(&self) -> impl Iterator<Item = (&Reason, &BTreeSet<Statement>)> {
        self.parts.iter()
    }

    /// Every statement, under each reason it is held for.
    pub fn statements(&self) -> impl Iterator<Item = &Statement> {
        self.parts.values().flatten()
    }

    /// Whether it holds nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.parts.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Access, Capability, FileKind, Labelling, Policy, Ports, Protocol, Statement, Target,
    };
    use crate::name::{Name, NameSet, Reason};

    fn name(text: &str) -> Name {
        Name::new(text).expect("a name")
    }

    fn reason(text: &str) -> Reason {
        Reason::read(&format!("the base: {text}")).expect("a reason")
    }

    fn allow(source: &str) -> Statement {
        Statement::Access {
            access: Access::Allow,
            source: name(source),
            target: Target::Itself,
            class: name("file"),
            permissions: NameSet::new([name("read")]).expect("a set"),
        }
    }

    /// Verifies: M4.311. Technique: partition. Oracle: relation.
    #[test]
    fn a_policy_holds_each_statement_under_each_of_its_reasons() {
        let mut policy = Policy::new();
        assert!(policy.is_empty());
        policy.insert(reason("b"), allow("b_t"));
        policy.insert(reason("a"), allow("a_t"));
        policy.insert(reason("a"), allow("a_t"));
        let mut other = Policy::new();
        other.insert(reason("b"), allow("a_t"));
        policy.merge(other);
        let reasons: Vec<_> = policy.parts().map(|(reason, _)| reason.text()).collect();
        assert_eq!(reasons, ["the base: a", "the base: b"]);
        assert_eq!(policy.statements().count(), 3);
        assert!(!policy.is_empty());
    }

    /// Verifies: M4.311. Technique: boundary. Oracle: specification.
    #[test]
    fn ports_run_from_the_lower_to_the_higher() {
        let one = Ports::one(53);
        assert_eq!((one.first(), one.last()), (53, 53));
        let range = Ports::range(1024, 65535).expect("forwards");
        assert_eq!((range.first(), range.last()), (1024, 65535));
        assert_eq!(Ports::range(7, 7), Ok(Ports::one(7)));
        assert_eq!(
            Ports::range(8, 7).expect_err("backwards").to_string(),
            "the ports 8 to 7 run backwards: give the lower first"
        );
    }

    /// Verifies: M4.311. Technique: partition. Oracle: specification
    /// (libsepol 3.12.2 polcaps.c; the CIL reference's keywords).
    #[test]
    fn every_keyword_is_the_one_cil_writes() {
        let capabilities: Vec<_> = Capability::ALL
            .iter()
            .map(|capability| capability.word())
            .collect();
        assert_eq!(
            capabilities,
            [
                "network_peer_controls",
                "open_perms",
                "extended_socket_class",
                "always_check_network",
                "cgroup_seclabel",
                "nnp_nosuid_transition",
                "genfs_seclabel_symlinks",
                "ioctl_skip_cloexec",
                "userspace_initial_context",
                "netlink_xperm",
                "netif_wildcard",
                "genfs_seclabel_wildcard",
                "functionfs_seclabel",
                "memfd_class",
                "bpf_token_perms",
            ]
        );
        let accesses: Vec<_> = Access::ALL.iter().map(|access| access.word()).collect();
        assert_eq!(accesses, ["allow", "auditallow", "neverallow"]);
        let kinds: Vec<_> = FileKind::ALL.iter().map(|kind| kind.word()).collect();
        assert_eq!(
            kinds,
            [
                "any", "file", "dir", "char", "block", "socket", "pipe", "symlink"
            ]
        );
        let labellings: Vec<_> = Labelling::ALL
            .iter()
            .map(|labelling| labelling.word())
            .collect();
        assert_eq!(labellings, ["xattr", "task", "trans"]);
        let protocols: Vec<_> = Protocol::ALL
            .iter()
            .map(|protocol| protocol.word())
            .collect();
        assert_eq!(protocols, ["tcp", "udp", "dccp", "sctp"]);
    }
}
