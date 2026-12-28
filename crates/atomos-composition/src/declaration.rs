// SPDX-License-Identifier: Apache-2.0

//! The closed set of resources (decision 0275 points 1 and 2), what each
//! one claims, reads and needs, where it runs and what it may do there --
//! derived from its kind and parameters, never written by hand -- and the
//! catalogue a machine's declarations are kept in, with its provenance and
//! one digest.
//!
//! **The catalogue's text.** As Puppet compiles a catalogue of resources,
//! a build gathers what every module declared into one, written as
//!
//! ```text
//! atomos-catalogue
//! declarations <n>
//! <resource>\t<provenance>     n lines, strictly ascending
//! ```
//!
//! each resource and provenance as its canonical term (`crate::term`),
//! the provenance's frames `module/instance`, the outermost first:
//! `(sysctl net.ipv4.ip_forward 1)\t(hardening/hardening)`. One resource
//! declared by two module instances is two lines, adjacent. [`Catalogue::read`]
//! accepts exactly what [`Catalogue::canonical`] writes, so its digest
//! ([`Catalogue::digest`], SHA-256, decision 0007) names one catalogue, and
//! a resource's own digest ([`Resource::digest`]) is the content of its
//! key (decision 0275 point 7).

use std::fmt;

use atomos_objects::{
    Aggregate, Aspect, DirectiveName, DropInTarget, Invalid, Name, NormalPath, Object, SectionName,
    SocketKey, TreePath, decimal,
};
use atomos_program_manifest::facts;

use crate::footprint::{Claim, Footprint, Grants, Need, Place, Read};
use crate::node::{Interface, ResourceIdentity, ResourceKind};
use crate::resource::{
    Account, BootCritical, Cmdline, Command, Content, Credential, Directory, Download, DropIn,
    Edit, Enablement, File, Group, Identifier, KernelModule, Link, Opening, Owner, Owns, Piece,
    Sections, Setting, Start, Sysctl, Tmpfiles, Unit, Value,
};
use crate::term::{Term, Termed, atom, refused};

/// A resource: one typed declaration of a piece of a machine's state, of
/// one kind of the closed set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Resource {
    /// A file.
    File(File),
    /// A directory.
    Directory(Directory),
    /// A symbolic link.
    Link(Link),
    /// A unit's definition.
    Unit(Unit),
    /// A drop-in.
    DropIn(DropIn),
    /// A unit's enablement.
    Enablement(Enablement),
    /// An account.
    Account(Account),
    /// A group.
    Group(Group),
    /// A kernel parameter.
    Sysctl(Sysctl),
    /// A kernel module's setting.
    KernelModule(KernelModule),
    /// A parameter of the kernel's command line.
    Cmdline(Cmdline),
    /// A tmpfiles entry.
    Tmpfiles(Tmpfiles),
    /// A firewall's opening.
    Opening(Opening),
    /// A credential a unit is handed.
    Credential(Credential),
    /// A unit the boot's assessment holds to.
    BootCritical(BootCritical),
    /// An aggregate's owner.
    Owns(Owns),
    /// A structured edit of a key.
    Edit(Edit),
    /// A download.
    Download(Download),
    /// The opaque command.
    Command(Command),
}

/// The directory units and their links are written to.
const UNITS: &str = "/etc/systemd/system";

/// The file systems a booted machine mounts over its tree, whose paths no
/// file of the image provides.
const RUNTIME: [&str; 4] = ["/dev", "/proc", "/sys", "/run"];

/// The directives systemd adds to rather than replaces when a drop-in sets
/// them again (systemd.unit(5), systemd.exec(5), systemd.service(5),
/// systemd.resource-control(5), systemd.socket(5), systemd.timer(5),
/// systemd.path(5)), beside every condition and assertion (`Condition*`,
/// `Assert*`): drop-ins contribute to them, and set the others exclusively
/// (the review's finding D4); an empty value, which resets a list, decides
/// it exclusively too ([`list_valued`]). Every directive whose form in the
/// shipped systemd's own table is a list is one ([`facts::systemd_form`],
/// [`LIST`]); these are the lists its table gives another form --
/// `OTHER`, `ENVIRON`, `TIMER` and the like.
const LIST_VALUED: [&str; 50] = [
    // Dependencies and installation.
    "WantedBy",
    "RequiredBy",
    "UpheldBy",
    "Alias",
    "Also",
    "Documentation",
    // The environment, credentials and programs run.
    "Environment",
    "EnvironmentFile",
    "PassEnvironment",
    "UnsetEnvironment",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "ImportCredential",
    "SetCredential",
    "SetCredentialEncrypted",
    // The sandbox.
    "TemporaryFileSystem",
    "MountImages",
    "ExtensionImages",
    "StateDirectory",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "SupplementaryGroups",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SystemCallFilter",
    "SystemCallArchitectures",
    "SystemCallLog",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "RestrictFileSystems",
    // Resource control.
    "DeviceAllow",
    "IPAddressAllow",
    "IPAddressDeny",
    "SocketBindAllow",
    "SocketBindDeny",
    "RestrictNetworkInterfaces",
    // What a socket links, a timer elapses on, a path unit watches.
    "Symlinks",
    "OnActiveSec",
    "OnBootSec",
    "OnStartupSec",
    "OnUnitActiveSec",
    "OnUnitInactiveSec",
    "OnCalendar",
    "PathExists",
    "PathExistsGlob",
    "PathChanged",
    "PathModified",
    "DirectoryNotEmpty",
];

/// The directives of a unit's executing section ([`executing`]) whose
/// every entry only narrows what the unit may reach (systemd.exec(5): paths
/// made read-only, inaccessible or not executable;
/// systemd.resource-control(5): addresses and ports denied), and the
/// environment: what any resource adds to, every unit's own included --
/// the review's finding D4, as the coordinator ruled it on 2026-12-28. The
/// environment a drop-in adds over a unit another resource writes may set
/// none of the dynamic loader's variables (the drop-in's realiser,
/// `realiser_drop_in`). `ReadOnlyDirectories=` and
/// `InaccessibleDirectories=` are the older names systemd still reads for
/// two of these lists (systemd.exec(5)), and stand with them.
const CONTRIBUTED: [&str; 8] = [
    "Environment",
    "ReadOnlyPaths",
    "ReadOnlyDirectories",
    "InaccessiblePaths",
    "InaccessibleDirectories",
    "NoExecPaths",
    "IPAddressDeny",
    "SocketBindDeny",
];

/// The lists of [`CONTRIBUTED`] whose entries narrow: an empty assignment
/// of one, which drops every entry before it (systemd.unit(5)), widens the
/// unit again, and a drop-in may not say it (the drop-in's realiser,
/// `realiser_drop_in`).
pub(crate) const NARROWING: [&str; 7] = [
    "ReadOnlyPaths",
    "ReadOnlyDirectories",
    "InaccessiblePaths",
    "InaccessibleDirectories",
    "NoExecPaths",
    "IPAddressDeny",
    "SocketBindDeny",
];

/// The lists of an executing section whose added entry widens what the
/// unit may reach or run (systemd.exec(5), systemd.resource-control(5),
/// systemd.socket(5)): its groups, capabilities, system calls, families,
/// namespaces, file systems, devices, addresses, ports and interfaces, the
/// paths written, executed or bound in and the images mounted, the
/// directories made for it, the files and credentials the manager reads
/// for it -- and, taken from the shipped systemd's own table
/// ([`widening`]), the commands run in its name, a `+` before one running
/// it outside every wall, and what a socket listens on.
/// `ReadWriteDirectories=` is the older name systemd still reads for
/// `ReadWritePaths=` (systemd.exec(5)). A unit writes them alone, said or
/// not ([`claims_unsaid`]); drop-ins over a unit no resource writes add
/// up, each entry its writer's, and the same entry said differently by two
/// is a contradiction (the drop-in's realiser, `realiser_drop_in`).
const WIDENING: [&str; 34] = [
    "SupplementaryGroups",
    "AmbientCapabilities",
    "CapabilityBoundingSet",
    "SystemCallFilter",
    "SystemCallArchitectures",
    "RestrictAddressFamilies",
    "RestrictNamespaces",
    "RestrictFileSystems",
    "DeviceAllow",
    "IPAddressAllow",
    "SocketBindAllow",
    "RestrictNetworkInterfaces",
    "ReadWritePaths",
    "ReadWriteDirectories",
    "ExecPaths",
    "BindPaths",
    "BindReadOnlyPaths",
    "TemporaryFileSystem",
    "MountImages",
    "ExtensionImages",
    "ExtensionDirectories",
    "StateDirectory",
    "RuntimeDirectory",
    "CacheDirectory",
    "LogsDirectory",
    "ConfigurationDirectory",
    "EnvironmentFile",
    "PassEnvironment",
    "UnsetEnvironment",
    "LoadCredential",
    "LoadCredentialEncrypted",
    "ImportCredential",
    "SetCredential",
    "SetCredentialEncrypted",
];

/// The form the shipped systemd's own table ([`facts::systemd_form`])
/// gives a command line's value (systemd.service(5), "Command lines"): a
/// program, then its arguments.
const COMMAND_LINE: &str = "PATH [ARGUMENT [...]]";

/// The form systemd's table gives what a socket listens on
/// (systemd.socket(5)).
const LISTENER: &str = "SOCKET [...]";

/// How systemd's table ends the form of a list -- one or more of what it
/// names --, a command line's but for the closing bracket of its
/// arguments.
const LIST: &str = "[...]";

/// Whether `directive` of the executing `[section]` is a widening list:
/// one of [`WIDENING`], a command line but the program the unit runs
/// (`ExecStart=`, [`DECIDING`]), or a listener -- the latter two by their
/// form in systemd's own table, so that a command or a listener a newer
/// systemd reads is never missed.
pub(crate) fn widening(section: &str, directive: &str) -> bool {
    widening_by(directive, facts::systemd_form(section, directive))
}

/// [`widening`], with the directive's `form` in its section.
fn widening_by(directive: &str, form: Option<&str>) -> bool {
    WIDENING.contains(&directive)
        || form == Some(LISTENER)
        || form == Some(COMMAND_LINE) && !DECIDING.contains(&directive)
}

/// Whether systemd adds to `directive` of `[section]` rather than replaces
/// it: a condition, an assertion, one of [`LIST_VALUED`], or one whose
/// form in systemd's own table is a list.
fn list_valued(section: &str, directive: &str) -> bool {
    LIST_VALUED.contains(&directive)
        || directive.starts_with("Condition")
        || directive.starts_with("Assert")
        || facts::systemd_form(section, directive)
            .is_some_and(|form| form.ends_with(LIST) || form == COMMAND_LINE)
}

/// The directives of an executing section that say whom the unit runs as,
/// and what decides the code it runs: its program, the root it is started
/// in, the image or directory, where it looks a program up, the control
/// groups it is given to manage, the bits that keep capabilities over a
/// change of user, and the service a socket starts (systemd.exec(5),
/// systemd.service(5), systemd.socket(5)). With the
/// directives its compiled walls say ([`atomos_program_manifest::Walls`])
/// and the widening lists, what a unit writes alone, said or not.
const DECIDING: [&str; 15] = [
    "ExecStart",
    "User",
    "Group",
    "DynamicUser",
    "RootDirectory",
    "RootImage",
    "RootImageOptions",
    "RootHash",
    "RootHashSignature",
    "RootVerity",
    "ExecSearchPath",
    "Delegate",
    "SecureBits",
    "PAMName",
    "Service",
];

/// Whether a unit claims `directive` of its executing `[section]` whether
/// it says it or not: one its program's walls say
/// ([`atomos_program_manifest::Walls::directives`]), one that decides whom
/// it runs as or the code it runs ([`DECIDING`]), or a widening list
/// ([`widening`]) -- but what any resource adds to ([`CONTRIBUTED`]). Every
/// other directive a unit says -- `Restart=`, `Nice=`, `CPUQuota=` -- is
/// its default, which a drop-in may set otherwise without contradicting it
/// (the coordinator's ruling of 2026-12-28 on the review's finding 2).
pub(crate) fn claims_unsaid(section: &str, directive: &str) -> bool {
    claims_unsaid_by(directive, facts::systemd_form(section, directive))
}

/// [`claims_unsaid`], with the directive's `form` in its section.
fn claims_unsaid_by(directive: &str, form: Option<&str>) -> bool {
    !CONTRIBUTED.contains(&directive)
        && (atomos_program_manifest::Walls::directives().any(|walled| walled == directive)
            || DECIDING.contains(&directive)
            || widening_by(directive, form))
}

/// How a resource claims `directive` it says in `section` of `target`, the
/// unit's own file when `writes` (a [`Unit`]) or a drop-in over it: added
/// to the target's drop-ins' aggregate, claimed alone, or -- a unit's
/// default -- not claimed at all.
fn claimed(
    target: &DropInTarget,
    section: &SectionName,
    directive: &str,
    resets: bool,
    writes: bool,
) -> Option<Claiming> {
    if executing(target, section) {
        if resets {
            Some(Claiming::Alone)
        } else if CONTRIBUTED.contains(&directive) || !writes && widening(section.text(), directive)
        {
            Some(Claiming::Added)
        } else if !writes || claims_unsaid(section.text(), directive) {
            Some(Claiming::Alone)
        } else {
            None
        }
    } else if !resets && list_valued(section.text(), directive) {
        Some(Claiming::Added)
    } else if writes {
        None
    } else {
        Some(Claiming::Alone)
    }
}

/// How a directive is claimed ([`claimed`]).
enum Claiming {
    /// Added to the target's drop-ins' aggregate.
    Added,
    /// One writer's.
    Alone,
}

/// Whether `section` of `target` is its unit's executing section, the
/// section of a type systemd starts processes for
/// ([`UnitType::executes`](atomos_objects::UnitType::executes)): `[Service]` of a
/// service, `[Socket]` of a socket.
pub(crate) fn executing(target: &DropInTarget, section: &SectionName) -> bool {
    matches!(target, DropInTarget::Unit(unit)
        if unit.kind().executes() && unit.kind().section() == Some(section.text()))
}

/// Whether `directive` of `[section]` names a program to run, first in its
/// value: a command line, which systemd expands variables in -- each by
/// its form in the shipped systemd's own table ([`COMMAND_LINE`]), so that
/// one a newer systemd reads is never written as plain text.
pub(crate) fn executed(section: &str, directive: &str) -> bool {
    facts::systemd_form(section, directive) == Some(COMMAND_LINE)
}

/// A footprint as it is derived.
#[derive(Default)]
struct Derived(Footprint);

impl Derived {
    fn exclusive(&mut self, object: Object) {
        self.0.claims.insert(Claim::Exclusive(object));
    }

    fn contributes(&mut self, to: Aggregate, at: Object) {
        self.0.claims.insert(Claim::Contributes { to, at });
    }

    fn read(&mut self, read: Read) {
        self.0.reads.insert(read);
    }

    fn need(&mut self, interface: Interface) {
        self.0.needs.insert(Need(interface));
    }

    /// An owner's account and group, each read and needed but `root`'s,
    /// whose identifiers are 0 by definition.
    fn owner(&mut self, owner: &Owner) {
        if owner.user.text() != "root" {
            self.read(Read::Object(Object::Account(owner.user.clone())));
            self.need(Interface::Account(owner.user.clone()));
        }
        if owner.group.text() != "root" {
            self.read(Read::Object(Object::Group(owner.group.clone())));
            self.need(Interface::Group(owner.group.clone()));
        }
    }

    /// The identifiers a value names, each a read of its one object.
    fn value(&mut self, value: &Value) {
        for piece in &value.0 {
            match piece {
                Piece::Text(_) => {}
                Piece::Uid(account) => self.read(Read::Object(Object::Account(account.clone()))),
                Piece::Gid(group) => self.read(Read::Object(Object::Group(group.clone()))),
            }
        }
    }

    /// A unit's or a drop-in's directives: each claimed on its target --
    /// contributed where systemd adds to it, exclusively where it replaces
    /// it --, each identifier it names read, and a service's programs and
    /// accounts needed.
    fn sections(&mut self, target: &DropInTarget, sections: &Sections, writes: bool) {
        for (section, directives) in sections {
            for (directive, value) in directives {
                self.value(value);
                let object = Object::Directive {
                    target: target.clone(),
                    section: section.clone(),
                    directive: directive.clone(),
                };
                // An empty value of a list resets it (systemd.unit(5)): it
                // decides the whole list, every other drop-in's entries too.
                let resets = value.0.iter().all(
                    |piece| matches!(piece, Piece::Text(line) if line.text().trim().is_empty()),
                );
                match claimed(target, section, directive.text(), resets, writes) {
                    Some(Claiming::Added) => {
                        self.contributes(Aggregate::DropIns(target.clone()), object);
                    }
                    Some(Claiming::Alone) => self.exclusive(object),
                    None => {}
                }
                if !matches!(target, DropInTarget::Unit(_)) || section.text() != "Service" {
                    continue;
                }
                let named = |text: &str| Name::read(text).ok();
                let whole = match value.0.as_slice() {
                    [Piece::Text(line)] => Some(line.text()),
                    _ => None,
                };
                match (directive.text(), value.0.first()) {
                    (command, Some(Piece::Text(line))) if executed("Service", command) => {
                        let program = line
                            .text()
                            .split_whitespace()
                            .next()
                            .unwrap_or_default()
                            .trim_start_matches(['@', '-', ':', '+', '!', '|']);
                        if let Ok(path) = NormalPath::read(program) {
                            self.need(Interface::Path(path));
                        }
                    }
                    ("User", _) => {
                        if let Some(name) = whole.and_then(named) {
                            self.need(Interface::Account(name));
                        }
                    }
                    ("Group", _) => {
                        if let Some(name) = whole.and_then(named) {
                            self.need(Interface::Group(name));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// A path built below a directory of the vocabulary's own of names that
/// hold no `/` and are neither `.` nor `..`.
fn below(directory: &str, name: &str) -> NormalPath {
    NormalPath::from(TreePath::built(format!("{directory}/{name}")))
}

impl Enablement {
    /// The link that enables, aliases or masks the unit.
    #[must_use]
    pub fn link(&self) -> NormalPath {
        match &self.start {
            Start::WantedBy(by) => below(&format!("{UNITS}/{by}.wants"), self.unit.text()),
            Start::RequiredBy(by) => below(&format!("{UNITS}/{by}.requires"), self.unit.text()),
            Start::Alias(name) => below(UNITS, name.text()),
            Start::Masked => below(UNITS, self.unit.text()),
        }
    }

    /// Where the unit's file is when it is the machine's own: beside the
    /// units written for it, under the template's name for a template's
    /// instance, as systemd loads an instance from its template's file.
    #[must_use]
    pub fn own(&self) -> NormalPath {
        below(UNITS, self.unit.file().text())
    }
}

impl Unit {
    /// The file the unit is written to.
    #[must_use]
    pub fn path(&self) -> NormalPath {
        below(UNITS, self.name.text())
    }
}

impl DropIn {
    /// The file the drop-in is written to.
    #[must_use]
    pub fn path(&self) -> NormalPath {
        below(
            self.target.directory().text(),
            &format!("{}.conf", self.name),
        )
    }

    /// Where its target unit's file is when a resource writes it, beside
    /// the units written for the machine: its template's for an instance,
    /// as systemd loads an instance from its template's file -- whose
    /// drop-ins it reads over the instance's too (systemd.unit(5)), so that
    /// the claims an instance's drop-in makes on its own name would miss
    /// those of the template's unit. None for a daemon's or a link file's.
    #[must_use]
    pub fn own(&self) -> Option<NormalPath> {
        match &self.target {
            DropInTarget::Unit(unit) => Some(below(UNITS, unit.file().text())),
            DropInTarget::Daemon(_) | DropInTarget::UdevLink(_) => None,
        }
    }
}

impl Resource {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> ResourceKind {
        match self {
            Self::File(_) => ResourceKind::File,
            Self::Directory(_) => ResourceKind::Directory,
            Self::Link(_) => ResourceKind::Link,
            Self::Unit(_) => ResourceKind::Unit,
            Self::DropIn(_) => ResourceKind::DropIn,
            Self::Enablement(_) => ResourceKind::Enablement,
            Self::Account(_) => ResourceKind::Account,
            Self::Group(_) => ResourceKind::Group,
            Self::Sysctl(_) => ResourceKind::Sysctl,
            Self::KernelModule(_) => ResourceKind::KernelModule,
            Self::Cmdline(_) => ResourceKind::Cmdline,
            Self::Tmpfiles(_) => ResourceKind::Tmpfiles,
            Self::Opening(_) => ResourceKind::Opening,
            Self::Credential(_) => ResourceKind::Credential,
            Self::BootCritical(_) => ResourceKind::BootCritical,
            Self::Owns(_) => ResourceKind::Owns,
            Self::Edit(_) => ResourceKind::Edit,
            Self::Download(_) => ResourceKind::Download,
            Self::Command(_) => ResourceKind::Command,
        }
    }

    /// The object it is identified by, which it claims, as a component of
    /// the composition; none for a download and a command
    /// ([`ResourceKind::namespace`]).
    #[must_use]
    pub fn identity(&self) -> Option<ResourceIdentity> {
        let object = match self {
            Self::File(File { path, .. })
            | Self::Link(Link { path, .. })
            | Self::Directory(Directory {
                path,
                exclusive: false,
                ..
            }) => Object::Path(path.clone()),
            Self::Directory(Directory { path, .. }) => Object::Subtree(path.clone()),
            Self::DropIn(drop_in) => Object::Path(drop_in.path()),
            Self::Enablement(enablement) => Object::Path(enablement.link()),
            Self::Unit(unit) => Object::Unit(unit.name.clone()),
            Self::Account(account) => Object::Account(account.name.clone()),
            Self::Group(group) => Object::Group(group.name.clone()),
            Self::Sysctl(sysctl) => Object::Sysctl(sysctl.key.clone()),
            Self::KernelModule(module) => Object::KernelModule {
                name: module.name.clone(),
                aspect: aspect(&module.setting),
            },
            Self::Cmdline(cmdline) => Object::Cmdline(cmdline.parameter.clone()),
            Self::Tmpfiles(entry) => Object::Tmpfiles(entry.path.clone()),
            Self::Opening(opening) => Object::Listen(SocketKey::opened(opening.port)),
            Self::Credential(credential) => Object::Credential {
                unit: credential.unit.clone(),
                name: credential.name.clone(),
            },
            Self::BootCritical(critical) => Object::Unit(critical.unit.clone()),
            Self::Owns(owns) => Object::Aggregate(owns.aggregate.clone()),
            Self::Edit(edit) => Object::Key {
                path: edit.path.clone(),
                key: edit.key.clone(),
            },
            Self::Download(_) | Self::Command(_) => return None,
        };
        Some(ResourceIdentity {
            kind: self.kind(),
            object,
        })
    }

    /// What it claims, reads and needs, derived from its parameters.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind of the closed set, read best as one table"
    )]
    pub fn footprint(&self) -> Footprint {
        let mut derived = Derived::default();
        match self {
            Self::File(file) => {
                derived.exclusive(Object::Path(file.path.clone()));
                derived.owner(&file.owner);
                match &file.content {
                    Content::Lines(lines) => lines.iter().for_each(|line| derived.value(line)),
                    Content::Structured { .. } | Content::Template { .. } => {}
                    Content::Project(path) => derived.read(Read::Project(path.clone())),
                    Content::Download(name) => derived.read(Read::Pin(name.clone())),
                }
            }
            Self::Directory(directory) => {
                derived.exclusive(if directory.exclusive {
                    Object::Subtree(directory.path.clone())
                } else {
                    Object::Path(directory.path.clone())
                });
                derived.owner(&directory.owner);
            }
            Self::Link(link) => {
                derived.exclusive(Object::Path(link.path.clone()));
                let target = NormalPath::from(link.target.clone());
                let runtime = RUNTIME.into_iter().any(|mounted| {
                    target.within(&NormalPath::from(TreePath::built(mounted.to_owned())))
                });
                if !runtime {
                    derived.need(Interface::Path(target));
                }
            }
            Self::Unit(unit) => {
                derived.exclusive(Object::Unit(unit.name.clone()));
                derived.exclusive(Object::Path(unit.path()));
                let target = DropInTarget::Unit(unit.name.clone());
                derived.sections(&target, &unit.sections, true);
                // Every directive of its executing section it decides,
                // whether it says it or not ([`claims_unsaid`]): one it
                // does not say has systemd's default -- `root` for a
                // service naming no user --, and a drop-in saying it is a
                // contradiction (the primitivesplan study's §2.10:
                // `User=root` in any drop-in).
                if let Some(section) = unit.name.kind().section()
                    && unit.name.kind().executes()
                {
                    for (directive, _) in facts::systemd_forms(section)
                        .filter(|(directive, form)| claims_unsaid_by(directive, Some(form)))
                    {
                        derived.exclusive(Object::Directive {
                            target: target.clone(),
                            section: SectionName::built(section),
                            directive: DirectiveName::built(directive),
                        });
                    }
                }
            }
            Self::DropIn(drop_in) => {
                derived.exclusive(Object::Path(drop_in.path()));
                derived.sections(&drop_in.target, &drop_in.sections, false);
                if let DropInTarget::Unit(unit) = &drop_in.target {
                    derived.need(Interface::Unit(unit.clone()));
                }
                // Whether the unit's file -- its template's, for an
                // instance -- is another resource's, whose walls a drop-in
                // may not reach past; and the other drop-ins over it, whose
                // entries its own must not say otherwise.
                if let Some(own) = drop_in.own() {
                    derived.read(Read::Absence(own));
                    derived.read(Read::Contributions(Aggregate::DropIns(
                        drop_in.target.clone(),
                    )));
                }
            }
            Self::Enablement(enablement) => {
                derived.exclusive(Object::Path(enablement.link()));
                if enablement.start != Start::Masked {
                    derived.need(Interface::Unit(enablement.unit.clone()));
                    // Whether the unit is the machine's own, which the
                    // link names relatively, or a package's.
                    derived.read(Read::Absence(enablement.own()));
                }
            }
            Self::Account(account) => {
                derived.contributes(Aggregate::Accounts, Object::Account(account.name.clone()));
                if let Identifier::Fixed(uid) = account.uid {
                    derived.contributes(Aggregate::Accounts, Object::Uid(uid));
                }
                for group in &account.groups {
                    derived.contributes(
                        Aggregate::Accounts,
                        Object::Member {
                            group: group.clone(),
                            account: account.name.clone(),
                        },
                    );
                    derived.need(Interface::Group(group.clone()));
                }
                derived.need(Interface::Path(account.shell.clone()));
                if let Some(home) = &account.home {
                    derived.exclusive(Object::Path(home.clone()));
                    derived.read(Read::Object(Object::Account(account.name.clone())));
                }
            }
            Self::Group(group) => {
                derived.contributes(Aggregate::Accounts, Object::Group(group.name.clone()));
                if let Identifier::Fixed(gid) = group.gid {
                    derived.contributes(Aggregate::Accounts, Object::Gid(gid));
                }
            }
            Self::Sysctl(sysctl) => derived.exclusive(Object::Sysctl(sysctl.key.clone())),
            Self::KernelModule(module) => {
                derived.exclusive(Object::KernelModule {
                    name: module.name.clone(),
                    aspect: aspect(&module.setting),
                });
                if module.setting == Setting::Load {
                    derived.need(Interface::KernelModule(module.name.clone()));
                }
            }
            Self::Cmdline(cmdline) => derived.contributes(
                Aggregate::Cmdline,
                Object::Cmdline(cmdline.parameter.clone()),
            ),
            Self::Tmpfiles(entry) => {
                derived.exclusive(Object::Tmpfiles(entry.path.clone()));
                derived.owner(&entry.owner);
            }
            Self::Opening(opening) => {
                derived.contributes(
                    Aggregate::Firewall,
                    Object::Listen(SocketKey::opened(opening.port)),
                );
                derived.need(Interface::Unit(opening.unit.clone()));
            }
            Self::Credential(credential) => {
                derived.contributes(
                    Aggregate::Credentials,
                    Object::Credential {
                        unit: credential.unit.clone(),
                        name: credential.name.clone(),
                    },
                );
                derived.need(Interface::Unit(credential.unit.clone()));
            }
            Self::BootCritical(critical) => {
                derived.contributes(
                    Aggregate::BootAssessment,
                    Object::Unit(critical.unit.clone()),
                );
                derived.need(Interface::Unit(critical.unit.clone()));
            }
            Self::Owns(owns) => {
                derived.exclusive(Object::Aggregate(owns.aggregate.clone()));
                for path in &owns.paths {
                    derived.exclusive(Object::Path(path.clone()));
                }
                derived.read(Read::Contributions(owns.aggregate.clone()));
            }
            Self::Edit(edit) => {
                derived.exclusive(Object::Key {
                    path: edit.path.clone(),
                    key: edit.key.clone(),
                });
                derived.read(Read::Path(edit.path.clone()));
                derived.need(Interface::Path(edit.path.clone()));
            }
            Self::Download(download) => derived.read(Read::Pin(download.name.clone())),
            Self::Command(command) => {
                for output in &command.outputs {
                    derived.exclusive(output.object());
                }
                for read in &command.reads {
                    derived.read(read.clone());
                }
                derived.read(Read::Tree);
                derived.read(Read::SourceDate);
                for path in &command.grants.project {
                    derived.read(Read::Project(path.clone()));
                }
                derived.need(Interface::Path(command.program.clone()));
            }
        }
        derived.0
    }

    /// Where its realisation runs: a command in the image's build sandbox
    /// (decision 0275 point 8), a download outside any image through the
    /// one cache, and every other kind computed by atomos, no program run.
    #[must_use]
    pub fn place(&self) -> Place {
        match self {
            Self::Command(_) => Place::ImageSandbox,
            Self::Download(_) => Place::Outside,
            _ => Place::Computed,
        }
    }

    /// The rights its realisation holds beyond its place's: a command's
    /// grants, and none for every other kind.
    #[must_use]
    pub fn grants(&self) -> Grants {
        match self {
            Self::Command(command) => command.grants.clone(),
            _ => Grants::default(),
        }
    }

    /// Its canonical text: the term of its parameters, headed by its
    /// kind's word.
    #[must_use]
    pub fn canonical(&self) -> String {
        self.term().text()
    }

    /// The SHA-256 of its canonical text: equal declarations, equal
    /// digests.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        atomos_cryptography::digest::content(self.canonical().as_bytes())
    }

    /// The resource a canonical text spells.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a text that spells no resource, or spells one in
    /// another spelling than its canonical text.
    pub fn read(text: &str) -> Result<Self, Invalid> {
        let resource = Self::from_term(&Term::read(text)?)?;
        if resource.canonical() != text {
            return Err(Invalid {
                text: text.to_owned(),
                what: "resource",
                why: "it is not the resource's one spelling",
            });
        }
        Ok(resource)
    }
}

/// The object aspect of a kernel module a setting decides.
fn aspect(setting: &Setting) -> Aspect {
    match setting {
        Setting::Load | Setting::Block => Aspect::Presence,
        Setting::Options(_) => Aspect::Options,
    }
}

impl Termed for Resource {
    fn term(&self) -> Term {
        match self {
            Self::File(file) => file.term(),
            Self::Directory(directory) => directory.term(),
            Self::Link(link) => link.term(),
            Self::Unit(unit) => unit.term(),
            Self::DropIn(drop_in) => drop_in.term(),
            Self::Enablement(enablement) => enablement.term(),
            Self::Account(account) => account.term(),
            Self::Group(group) => group.term(),
            Self::Sysctl(sysctl) => sysctl.term(),
            Self::KernelModule(module) => module.term(),
            Self::Cmdline(cmdline) => cmdline.term(),
            Self::Tmpfiles(entry) => entry.term(),
            Self::Opening(opening) => opening.term(),
            Self::Credential(credential) => credential.term(),
            Self::BootCritical(critical) => critical.term(),
            Self::Owns(owns) => owns.term(),
            Self::Edit(edit) => edit.term(),
            Self::Download(download) => download.term(),
            Self::Command(command) => command.term(),
        }
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let kind = ResourceKind::EVERY
            .into_iter()
            .find(|kind| term.head() == Some(kind.word()))
            .ok_or_else(|| refused(term, "resource", "it names no kind of resource"))?;
        Ok(match kind {
            ResourceKind::File => Self::File(Termed::from_term(term)?),
            ResourceKind::Directory => Self::Directory(Termed::from_term(term)?),
            ResourceKind::Link => Self::Link(Termed::from_term(term)?),
            ResourceKind::Unit => Self::Unit(Termed::from_term(term)?),
            ResourceKind::DropIn => Self::DropIn(Termed::from_term(term)?),
            ResourceKind::Enablement => Self::Enablement(Termed::from_term(term)?),
            ResourceKind::Account => Self::Account(Termed::from_term(term)?),
            ResourceKind::Group => Self::Group(Termed::from_term(term)?),
            ResourceKind::Sysctl => Self::Sysctl(Termed::from_term(term)?),
            ResourceKind::KernelModule => Self::KernelModule(Termed::from_term(term)?),
            ResourceKind::Cmdline => Self::Cmdline(Termed::from_term(term)?),
            ResourceKind::Tmpfiles => Self::Tmpfiles(Termed::from_term(term)?),
            ResourceKind::Opening => Self::Opening(Termed::from_term(term)?),
            ResourceKind::Credential => Self::Credential(Termed::from_term(term)?),
            ResourceKind::BootCritical => Self::BootCritical(Termed::from_term(term)?),
            ResourceKind::Owns => Self::Owns(Termed::from_term(term)?),
            ResourceKind::Edit => Self::Edit(Termed::from_term(term)?),
            ResourceKind::Download => Self::Download(Termed::from_term(term)?),
            ResourceKind::Command => Self::Command(Termed::from_term(term)?),
        })
    }
}

impl atomos_graph::Canonical for Resource {
    type Malformed = Invalid;

    fn canonical(&self) -> String {
        Self::canonical(self)
    }

    fn read(text: &str) -> Result<Self, Invalid> {
        Self::read(text)
    }
}

/// One module instance a declaration passed through: the module and its
/// instance's name, written `module/instance`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Frame {
    /// The module.
    pub module: Name,
    /// The instance.
    pub instance: Name,
}

impl Termed for Frame {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let (module, instance) = atom(term, "frame")?
            .split_once('/')
            .ok_or_else(|| refused(term, "frame", "it is not module/instance"))?;
        Ok(Self {
            module: Name::read(module)?,
            instance: Name::read(instance)?,
        })
    }
}

/// A declaration's provenance: the chain of module instances that
/// declared it, the outermost first -- never empty, and an attribute of
/// the resource, never an edge (decision 0275 points 4 and 5 (d)).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Provenance(Vec<Frame>);

impl Provenance {
    /// The provenance of a declaration its outermost module instance made
    /// itself.
    #[must_use]
    pub fn new(outermost: Frame) -> Self {
        Self(vec![outermost])
    }

    /// The provenance of a declaration made by the module instance
    /// `inner`, called by this chain's innermost.
    #[must_use]
    pub fn through(&self, inner: Frame) -> Self {
        let mut frames = self.0.clone();
        frames.push(inner);
        Self(frames)
    }

    /// Its frames, the outermost first.
    #[must_use]
    pub fn frames(&self) -> &[Frame] {
        &self.0
    }

    /// Its canonical text, as a catalogue's line writes it:
    /// `(module/instance ...)`, the outermost first.
    #[must_use]
    pub fn canonical(&self) -> String {
        self.term().text()
    }
}

impl Termed for Provenance {
    fn term(&self) -> Term {
        self.0.term()
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let frames = Vec::from_term(term)?;
        if frames.is_empty() {
            return Err(refused(term, "provenance", "it names no module instance"));
        }
        Ok(Self(frames))
    }
}

/// A resource as declared, with its provenance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Declared {
    /// The resource.
    pub resource: Resource,
    /// Who declared it.
    pub provenance: Provenance,
}

impl Declared {
    /// Its line of a catalogue, without the line feed.
    fn line(&self) -> String {
        format!(
            "{}\t{}",
            self.resource.canonical(),
            self.provenance.canonical()
        )
    }
}

/// The declarations of a machine, each once, in the catalogue's order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Catalogue {
    declared: Vec<Declared>,
}

/// Why a text is no catalogue.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the catalogue cannot be read: {why}")]
pub struct NoCatalogue {
    /// The line, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// The catalogue's first line: the format's name alone (Q-535).
const HEADER: &str = "atomos-catalogue";

impl Catalogue {
    /// The catalogue of these declarations, in its order, each once.
    pub fn new(declared: impl IntoIterator<Item = Declared>) -> Self {
        let mut lines: Vec<(String, Declared)> = declared
            .into_iter()
            .map(|declared| (declared.line(), declared))
            .collect();
        lines.sort_by(|(left, _), (right, _)| left.cmp(right));
        lines.dedup_by(|(left, _), (right, _)| left == right);
        Self {
            declared: lines.into_iter().map(|(_, declared)| declared).collect(),
        }
    }

    /// Its declarations, in its order.
    #[must_use]
    pub fn declared(&self) -> &[Declared] {
        &self.declared
    }

    /// Its one text.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut text = format!("{HEADER}\ndeclarations {}\n", self.declared.len());
        for declared in &self.declared {
            text.push_str(&declared.line());
            text.push('\n');
        }
        text
    }

    /// The SHA-256 of its text: one catalogue, one digest.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        atomos_cryptography::digest::content(self.canonical().as_bytes())
    }

    /// The catalogue a text holds.
    ///
    /// # Errors
    ///
    /// [`NoCatalogue`] for a text that is not exactly what
    /// [`Catalogue::canonical`] writes for some catalogue, naming its line.
    pub fn read(text: &str) -> Result<Self, NoCatalogue> {
        let malformed = |line, why| NoCatalogue { line, why };
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some(&format!("{HEADER}\n")) {
            return Err(malformed(1, "it is not \"atomos-catalogue\""));
        }
        let count = lines
            .next()
            .and_then(|line| line.strip_prefix("declarations "))
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(decimal::<usize>)
            .ok_or_else(|| malformed(2, "it is not \"declarations <n>\""))?;
        let mut declared = Vec::new();
        let mut before: Option<&str> = None;
        for at in 0..count {
            let number = at + 3;
            let line = lines
                .next()
                .and_then(|line| line.strip_suffix('\n'))
                .ok_or_else(|| {
                    malformed(number, "the catalogue ends before its last declaration")
                })?;
            let (resource, provenance) = line
                .split_once('\t')
                .ok_or_else(|| malformed(number, "it is not <resource>\\t<provenance>"))?;
            let resource =
                Resource::read(resource).map_err(|error| malformed(number, error.why))?;
            let provenance = Term::read(provenance)
                .and_then(|term| Provenance::from_term(&term))
                .map_err(|error| malformed(number, error.why))?;
            if before.is_some_and(|before| before >= line) {
                return Err(malformed(
                    number,
                    "it does not follow the line before it in the catalogue's order",
                ));
            }
            before = Some(line);
            declared.push(Declared {
                resource,
                provenance,
            });
        }
        if lines.next().is_some() {
            return Err(malformed(
                count + 3,
                "something follows the last declaration",
            ));
        }
        Ok(Self { declared })
    }
}

impl fmt::Display for Frame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.module, self.instance)
    }
}

#[cfg(test)]
mod tests {
    use atomos_objects::{DirectiveName, SectionName, UnitType};
    use atomos_program_manifest::facts;

    use super::{
        COMMAND_LINE, CONTRIBUTED, DECIDING, LIST, LIST_VALUED, NARROWING, WIDENING, claims_unsaid,
        executed, list_valued, widening,
    };

    /// Verifies: REQ-RESOURCE-54. Technique: exhaustive. Oracle: specification.
    ///
    /// Every name a unit may claim a directive by whether it says it or not
    /// -- each executing type's section and every directive the shipped
    /// systemd knows there -- one `read` takes as it is (systemd.syntax(7));
    /// every widening list and every deciding directive one systemd knows,
    /// each claimed unsaid; every directive any resource adds to a list
    /// systemd knows in a service's section, never claimed unsaid, the
    /// narrowing ones among them; and a unit's defaults (`Restart=`,
    /// `Nice=`, `CPUQuota=`) left to it: so that what is claimed is what
    /// systemd reads, and a contribution is never a scalar named twice.
    #[test]
    fn every_claimed_directive_is_one_systemd_reads_and_every_contribution_a_list() {
        let executing: Vec<UnitType> = UnitType::EVERY
            .into_iter()
            .filter(|kind| kind.executes())
            .collect();
        assert_eq!(
            executing,
            [
                UnitType::Service,
                UnitType::Socket,
                UnitType::Mount,
                UnitType::Swap
            ]
        );
        for kind in executing {
            let section = kind.section().expect("an executing type's section");
            assert_eq!(
                SectionName::read(section).map(|name| name.text().to_owned()),
                Ok(SectionName::built(section).text().to_owned())
            );
            let directives: Vec<&str> = facts::systemd_directives(section).collect();
            assert!(directives.contains(&"User"), "{section}");
            for directive in directives {
                assert_eq!(
                    DirectiveName::read(directive).map(|name| name.text().to_owned()),
                    Ok(DirectiveName::built(directive).text().to_owned()),
                    "{section}: {directive}"
                );
            }
        }
        for contributed in CONTRIBUTED {
            assert!(list_valued("Service", contributed), "{contributed}");
            assert!(
                facts::systemd_knows("Service", contributed),
                "{contributed}"
            );
            assert!(!claims_unsaid("Service", contributed), "{contributed}");
        }
        // Every list taken by hand one systemd knows somewhere, and one its
        // table gives no list's form (else it is the table's to say); every
        // widening list and every deciding directive one it knows in an
        // executing section: so that no name claimed is one systemd never
        // reads, and nothing is said twice.
        let anywhere = ["Unit", "Install", "Service", "Socket", "Timer", "Path"];
        for listed in LIST_VALUED {
            let forms: Vec<&str> = anywhere
                .iter()
                .filter_map(|section| facts::systemd_form(section, listed))
                .collect();
            assert!(!forms.is_empty(), "{listed}");
            assert!(
                forms.iter().all(|form| !form.ends_with(LIST)),
                "{listed}: {forms:?}"
            );
        }
        for widening in WIDENING {
            assert!(list_valued("Service", widening), "{widening}");
            assert!(facts::systemd_knows("Service", widening), "{widening}");
            assert!(claims_unsaid("Service", widening), "{widening}");
        }
        for deciding in DECIDING {
            assert!(
                ["Service", "Socket"]
                    .iter()
                    .any(|section| claims_unsaid(section, deciding)),
                "{deciding}"
            );
        }
        // A unit's defaults, which a drop-in may set otherwise.
        for default in [
            "Restart",
            "Nice",
            "CPUQuota",
            "TimeoutStartSec",
            "Description",
        ] {
            assert!(!claims_unsaid("Service", default), "{default}");
        }
        for narrowing in NARROWING {
            assert!(CONTRIBUTED.contains(&narrowing), "{narrowing}");
        }
    }

    /// Verifies: REQ-RESOURCE-54. Technique: exhaustive. Oracle: the
    /// shipped systemd's own table (`systemd --dump-configuration-items`).
    ///
    /// Every list of every executing section, as systemd's own table gives
    /// it, judged: added to by any resource, or claimed by the unit alone,
    /// said or not -- every command line and every listener among them,
    /// and every command line written as one -- so that a list systemd
    /// adds, or an older name it still reads, is never left a default a
    /// drop-in widens the unit by unseen (the review's finding 2).
    #[test]
    fn every_list_of_an_executing_section_is_judged_by_systemd_s_own_table() {
        for section in ["Service", "Socket", "Mount", "Swap"] {
            for (directive, form) in facts::systemd_forms(section)
                .filter(|(_, form)| form.ends_with(LIST) || *form == COMMAND_LINE)
            {
                assert!(list_valued(section, directive), "[{section}] {directive}");
                assert!(
                    CONTRIBUTED.contains(&directive) || claims_unsaid(section, directive),
                    "[{section}] {directive}={form}"
                );
                assert_eq!(
                    executed(section, directive),
                    form == COMMAND_LINE,
                    "[{section}] {directive}"
                );
            }
        }
        for (section, directive) in [
            ("Socket", "ExecStopPre"),
            ("Socket", "ListenUSBFunction"),
            ("Socket", "Service"),
            ("Service", "ReadWriteDirectories"),
        ] {
            assert!(claims_unsaid(section, directive), "[{section}] {directive}");
        }
        assert!(executed("Socket", "ExecStopPre"));
        assert!(!executed("Service", "ExecSearchPath"));
        assert!(!widening("Service", "ExecStart"));
        assert!(list_valued("Unit", "BindTo"));
        assert!(list_valued("Unit", "ConditionPathExists"));
        assert!(!list_valued("Unit", "Description"));
    }
}
