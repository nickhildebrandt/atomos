// SPDX-License-Identifier: Apache-2.0

//! The composition's nodes (decision 0264's node table, as decision 0275
//! point 5 amends it; 0275 proposed, not yet on develop): artefacts, roots of intent, components, interfaces,
//! owned objects and files, each with one text.
//!
//! A node's text says its kind first and its identity after it, each
//! field in the spelling its own ecosystem uses -- Debian's
//! `name_version_architecture`, Cargo's `name@version`, a key as its
//! namespace's word and its value:
//!
//! | Node | Text |
//! |---|---|
//! | artefact | `artefact:system`, `artefact:container:<name>` |
//! | root of intent | `intent:base`, `intent:module:<instance>`, `intent:firmware:<category>` |
//! | Debian package | `component:debian:libssl3t64_3.5.1-1_amd64` |
//! | atomos's own package | `component:local:atomos-keyring_0.1.0_amd64` |
//! | a module's resource | `component:resource:file:path:/etc/hosts` |
//! | build product | `component:product:<step>` |
//! | crate | `component:crate:serde@1.0.228` |
//! | interface | `interface:soname:libssl.so.3`, `interface:slot:pam:pam_systemd.so` |
//! | owned object | `object:sysctl:net.ipv4.ip_forward`, `object:listen:tcp:[::]:22` |
//! | file | `file:system:/usr/bin/env` |
//!
//! Only the last field of a text may hold a `:`; the fields before it are
//! names that hold none.

use std::fmt;
use std::net::SocketAddr;

use crate::namespace::Namespace;
use crate::number::decimal;
use crate::path::TreePath;

/// A node of the composition.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    /// What the build delivers.
    Artefact(Artefact),
    /// What someone wanted: a root every member is reached from.
    Intent(Intent),
    /// A part an artefact is made of.
    Component(Component),
    /// What is needed, met by providers: a group of one of n.
    Interface(Interface),
    /// What one resource decides exclusively (decision 0275 point 5 (a)).
    Object(Object),
    /// A file in a tree.
    File(File),
}

/// An artefact the build delivers, each the closure of its roots
/// (decision 0264 point 2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Artefact {
    /// The system tree, its slot's file system.
    System,
    /// The initramfs, assembled file by file.
    Initramfs,
    /// The unified kernel image: stub, kernel, initramfs, command line.
    Uki,
    /// The disk image: the boot partition, the slots and their verity.
    Disk,
    /// The virtual machine's image: the disk and the firmware's variables.
    VirtualMachine,
    /// The test image: the system tree and its test phase.
    Test,
    /// A container image atomos makes from nothing, by its name.
    Container(String),
}

/// A root of intent: what someone wanted, every member derived below it
/// (decision 0264's table of roots).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Intent {
    /// Debian's Essential and required set, without the package tooling.
    Base,
    /// A module instance of the machine, by its name.
    Module(String),
    /// The project's `packages:`.
    Packages,
    /// The atomos Desktop, where it is configured.
    Desktop,
    /// The atomos Manual, where it is configured.
    Manual,
    /// The kernel and the boot stub.
    Kernel,
    /// A firmware category consented to, by its name (Q-466).
    Firmware(String),
    /// The build phase: the package tooling, gone once the image is done.
    Build,
    /// The test phase: the test daemon and its claims.
    Test,
}

/// A component: what an artefact holds, by its identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Component {
    /// A package of Debian's archive.
    Debian(Package),
    /// A package atomos builds: its own programs and a recipe's output.
    Local(Package),
    /// What a module declared, identified by the object it claims: the
    /// "module output" of decision 0264, as decision 0275 point 5 (c)
    /// makes it a resource.
    Resource(Resource),
    /// What a build step makes and no package ships, by the step's name:
    /// `ld.so.cache`, `gschemas.compiled`, the CA bundle.
    Product(String),
    /// A crate a program of atomos's own is built from.
    Crate(Crate),
}

/// A Debian package's identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package {
    /// Its name (Debian Policy 5.6.1).
    pub name: String,
    /// Its version (Debian Policy 5.6.12).
    pub version: String,
    /// Its architecture: `amd64`, or `all`.
    pub architecture: String,
}

/// A crate's identity, as Cargo's lock names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Crate {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
}

/// A resource: what a module declared, identified by its kind and the
/// object it claims exclusively (decision 0275 point 1; 0275 proposed, not
/// yet on develop).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Resource {
    /// Its kind.
    pub kind: ResourceKind,
    /// The object it is identified by, in its kind's namespace
    /// ([`ResourceKind::namespace`]).
    pub object: Object,
}

/// The kinds of resource no open question of decision 0275 (proposed, not
/// yet on develop) holds and an image's own tree holds; the held ones --
/// permissions, edits and alternatives (its F1 and F5), the command (F2) --
/// and the download, a blob by its digest rather than an object of the
/// tree, join with their rows (roadmap M3.136). A kind is written with its
/// namespace's word where the two name one thing (`kmod`, `cmdline`).
///
/// **No package kind, deliberately.** `package` is an interface only
/// ([`Namespace::Package`]), never an owned object: a package is shared, so
/// two modules that both want libc6 agree rather than contradict, as two
/// exclusive claims would. A module that wants a package states a need on
/// `interface:package:<name>`, which the package installed meets (decision
/// 0264, amending 0275 point 1's list of claimed namespaces).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResourceKind {
    /// A file, whole.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Link,
    /// A unit's definition.
    Unit,
    /// A drop-in: of a unit, of a daemon's configuration, of udev's.
    DropIn,
    /// A unit wanted, aliased or masked: the link that says so.
    Enablement,
    /// An account.
    Account,
    /// A group.
    Group,
    /// A kernel parameter.
    Sysctl,
    /// A kernel module loaded, given options or blocked.
    KernelModule,
    /// A parameter of the kernel's command line.
    Cmdline,
    /// A tmpfiles entry.
    Tmpfiles,
}

impl ResourceKind {
    /// Every kind, once.
    pub const EVERY: [Self; 12] = [
        Self::File,
        Self::Directory,
        Self::Link,
        Self::Unit,
        Self::DropIn,
        Self::Enablement,
        Self::Account,
        Self::Group,
        Self::Sysctl,
        Self::KernelModule,
        Self::Cmdline,
        Self::Tmpfiles,
    ];

    /// The word a file writes the kind with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Link => "link",
            Self::Unit => "unit",
            Self::DropIn => "drop-in",
            Self::Enablement => "enablement",
            Self::Account => "account",
            Self::Group => "group",
            Self::Sysctl => "sysctl",
            Self::KernelModule => "kmod",
            Self::Cmdline => "cmdline",
            Self::Tmpfiles => "tmpfiles",
        }
    }

    /// The namespace of the object a resource of the kind is identified
    /// by: a file, a directory, a link, a drop-in and an enablement by
    /// their path; the others by the object they are.
    #[must_use]
    pub fn namespace(self) -> Namespace {
        match self {
            Self::File | Self::Directory | Self::Link | Self::DropIn | Self::Enablement => {
                Namespace::Path
            }
            Self::Unit => Namespace::Unit,
            Self::Account => Namespace::Account,
            Self::Group => Namespace::Group,
            Self::Sysctl => Namespace::Sysctl,
            Self::KernelModule => Namespace::KernelModule,
            Self::Cmdline => Namespace::Cmdline,
            Self::Tmpfiles => Namespace::Tmpfiles,
        }
    }
}

/// An interface: what a need names and providers meet (decision 0264).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Interface {
    /// A path.
    Path(TreePath),
    /// A shared object by its soname.
    Soname(String),
    /// A plugin slot.
    Slot(Slot),
    /// A feature of a `.note.dlopen`.
    Feature(Feature),
    /// A firmware file, by its name beneath the firmware directory.
    Firmware(String),
    /// A unit.
    Unit(String),
    /// A D-Bus name.
    Dbus(String),
    /// A kernel module.
    KernelModule(String),
    /// An account.
    Account(String),
    /// A group.
    Group(String),
    /// A package name, real or virtual.
    Package(String),
}

/// A plugin slot: the registry's family and the key a plugin fills.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    /// The registry.
    pub family: Family,
    /// What a plugin fills in it: `pam_systemd.so`, `vendor`,
    /// `image/svg+xml`, `element:pulsesrc`.
    pub key: String,
}

/// The plugin registries decision 0264 reads (its typed needs and registry
/// edges).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// PAM's modules.
    Pam,
    /// The name service switch's modules.
    Nss,
    /// glibc's character set converters.
    Gconv,
    /// EGL's vendor libraries (glvnd).
    Egl,
    /// Vulkan's drivers and layers.
    Vulkan,
    /// GBM's backends.
    Gbm,
    /// GIO's extension points.
    Gio,
    /// GTK's media backend.
    Gtk,
    /// gdk-pixbuf's image loaders.
    Pixbuf,
    /// p11-kit's modules.
    P11,
    /// PipeWire's SPA plugins.
    Spa,
    /// GStreamer's elements.
    Gst,
}

impl Family {
    /// Every family, once.
    pub const EVERY: [Self; 12] = [
        Self::Pam,
        Self::Nss,
        Self::Gconv,
        Self::Egl,
        Self::Vulkan,
        Self::Gbm,
        Self::Gio,
        Self::Gtk,
        Self::Pixbuf,
        Self::P11,
        Self::Spa,
        Self::Gst,
    ];

    /// The word a file writes the family with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Pam => "pam",
            Self::Nss => "nss",
            Self::Gconv => "gconv",
            Self::Egl => "egl",
            Self::Vulkan => "vulkan",
            Self::Gbm => "gbm",
            Self::Gio => "gio",
            Self::Gtk => "gtk",
            Self::Pixbuf => "pixbuf",
            Self::P11 => "p11",
            Self::Spa => "spa",
            Self::Gst => "gst",
        }
    }
}

/// A feature a program's `.note.dlopen` names: `systemd:tpm2`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Feature {
    /// Whose feature: the note's owner.
    pub owner: String,
    /// The feature's name.
    pub name: String,
}

/// An owned object: what one resource decides exclusively (decision 0275
/// points 1 and 5 (a)).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Object {
    /// A path of the system tree.
    Path(TreePath),
    /// A key inside a file.
    Key {
        /// The file.
        path: TreePath,
        /// The key, in the file's own format.
        key: String,
    },
    /// A unit, or one directive of it a drop-in sets.
    Unit {
        /// The unit's name.
        name: String,
        /// `<Section>.<Directive>`, for a drop-in's directive.
        directive: Option<String>,
    },
    /// A D-Bus name's ownership.
    Dbus(String),
    /// A kernel module's loading, options and blocking.
    KernelModule(String),
    /// An account.
    Account(String),
    /// A group.
    Group(String),
    /// A user identifier.
    Uid(u32),
    /// A group identifier.
    Gid(u32),
    /// A kernel parameter.
    Sysctl(String),
    /// A parameter of the kernel's command line.
    Cmdline(String),
    /// A Debian alternative.
    Alternative(String),
    /// A path tmpfiles makes.
    Tmpfiles(TreePath),
    /// A socket listened on.
    Listen {
        /// Its protocol.
        protocol: Protocol,
        /// Its address and port.
        address: SocketAddr,
    },
}

/// The protocol of a socket listened on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// The word a file writes the protocol with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// A file: its tree and its path in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct File {
    /// The tree it is in.
    pub tree: Tree,
    /// Its path there.
    pub path: TreePath,
}

/// A tree files are in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tree {
    /// The system tree.
    System,
    /// The initramfs.
    Initramfs,
    /// The EFI system partition.
    Esp,
    /// A container image's, by its name.
    Container(String),
}

impl Interface {
    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> Namespace {
        match self {
            Self::Path(_) => Namespace::Path,
            Self::Soname(_) => Namespace::Soname,
            Self::Slot(_) => Namespace::Slot,
            Self::Feature(_) => Namespace::Feature,
            Self::Firmware(_) => Namespace::Firmware,
            Self::Unit(_) => Namespace::Unit,
            Self::Dbus(_) => Namespace::Dbus,
            Self::KernelModule(_) => Namespace::KernelModule,
            Self::Account(_) => Namespace::Account,
            Self::Group(_) => Namespace::Group,
            Self::Package(_) => Namespace::Package,
        }
    }
}

impl Object {
    /// Its namespace.
    #[must_use]
    pub fn namespace(&self) -> Namespace {
        match self {
            Self::Path(_) => Namespace::Path,
            Self::Key { .. } => Namespace::Key,
            Self::Unit { .. } => Namespace::Unit,
            Self::Dbus(_) => Namespace::Dbus,
            Self::KernelModule(_) => Namespace::KernelModule,
            Self::Account(_) => Namespace::Account,
            Self::Group(_) => Namespace::Group,
            Self::Uid(_) => Namespace::Uid,
            Self::Gid(_) => Namespace::Gid,
            Self::Sysctl(_) => Namespace::Sysctl,
            Self::Cmdline(_) => Namespace::Cmdline,
            Self::Alternative(_) => Namespace::Alternative,
            Self::Tmpfiles(_) => Namespace::Tmpfiles,
            Self::Listen { .. } => Namespace::Listen,
        }
    }

    /// Its text after `object:`: the namespace's word and its key.
    fn text(&self) -> String {
        let key = match self {
            Self::Path(path) | Self::Tmpfiles(path) => path.to_string(),
            Self::Key { path, key } => format!("{path}#{key}"),
            Self::Unit {
                name,
                directive: Some(directive),
            } => format!("{name}#{directive}"),
            Self::Unit {
                name,
                directive: None,
            }
            | Self::Dbus(name)
            | Self::KernelModule(name)
            | Self::Account(name)
            | Self::Group(name)
            | Self::Sysctl(name)
            | Self::Cmdline(name)
            | Self::Alternative(name) => name.clone(),
            Self::Uid(id) | Self::Gid(id) => id.to_string(),
            Self::Listen { protocol, address } => format!("{}:{address}", protocol.word()),
        };
        format!("{}:{key}", self.namespace().word())
    }
}

impl fmt::Display for Node {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Artefact(artefact) => match artefact {
                Artefact::System => formatter.write_str("artefact:system"),
                Artefact::Initramfs => formatter.write_str("artefact:initramfs"),
                Artefact::Uki => formatter.write_str("artefact:uki"),
                Artefact::Disk => formatter.write_str("artefact:disk"),
                Artefact::VirtualMachine => formatter.write_str("artefact:virtual-machine"),
                Artefact::Test => formatter.write_str("artefact:test"),
                Artefact::Container(name) => write!(formatter, "artefact:container:{name}"),
            },
            Self::Intent(intent) => match intent {
                Intent::Base => formatter.write_str("intent:base"),
                Intent::Module(instance) => write!(formatter, "intent:module:{instance}"),
                Intent::Packages => formatter.write_str("intent:packages"),
                Intent::Desktop => formatter.write_str("intent:desktop"),
                Intent::Manual => formatter.write_str("intent:manual"),
                Intent::Kernel => formatter.write_str("intent:kernel"),
                Intent::Firmware(category) => write!(formatter, "intent:firmware:{category}"),
                Intent::Build => formatter.write_str("intent:build"),
                Intent::Test => formatter.write_str("intent:test"),
            },
            Self::Component(component) => match component {
                Component::Debian(package) => write!(
                    formatter,
                    "component:debian:{}_{}_{}",
                    package.name, package.version, package.architecture
                ),
                Component::Local(package) => write!(
                    formatter,
                    "component:local:{}_{}_{}",
                    package.name, package.version, package.architecture
                ),
                Component::Resource(resource) => write!(
                    formatter,
                    "component:resource:{}:{}",
                    resource.kind.word(),
                    resource.object.text()
                ),
                Component::Product(step) => write!(formatter, "component:product:{step}"),
                Component::Crate(identity) => {
                    write!(
                        formatter,
                        "component:crate:{}@{}",
                        identity.name, identity.version
                    )
                }
            },
            Self::Interface(interface) => {
                let key = match interface {
                    Interface::Path(path) => path.to_string(),
                    Interface::Slot(slot) => format!("{}:{}", slot.family.word(), slot.key),
                    Interface::Feature(feature) => format!("{}:{}", feature.owner, feature.name),
                    Interface::Soname(name)
                    | Interface::Firmware(name)
                    | Interface::Unit(name)
                    | Interface::Dbus(name)
                    | Interface::KernelModule(name)
                    | Interface::Account(name)
                    | Interface::Group(name)
                    | Interface::Package(name) => name.clone(),
                };
                write!(
                    formatter,
                    "interface:{}:{key}",
                    interface.namespace().word()
                )
            }
            Self::Object(object) => write!(formatter, "object:{}", object.text()),
            Self::File(file) => match &file.tree {
                Tree::System => write!(formatter, "file:system:{}", file.path),
                Tree::Initramfs => write!(formatter, "file:initramfs:{}", file.path),
                Tree::Esp => write!(formatter, "file:esp:{}", file.path),
                Tree::Container(name) => write!(formatter, "file:container:{name}:{}", file.path),
            },
        }
    }
}

/// Why a text is no node.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("\"{text}\" is no node of the composition: {why}")]
pub struct NoNode {
    /// The whole text.
    pub text: String,
    /// What is wrong with it.
    pub why: &'static str,
}

/// A text's fields as a node's reader takes them apart, each refusal
/// naming the whole text.
struct Reader<'t> {
    text: &'t str,
}

impl<'t> Reader<'t> {
    fn refused(&self, why: &'static str) -> NoNode {
        NoNode {
            text: self.text.to_owned(),
            why,
        }
    }

    /// A field and the rest after its `:`.
    fn split(&self, rest: &'t str, why: &'static str) -> Result<(&'t str, &'t str), NoNode> {
        rest.split_once(':').ok_or_else(|| self.refused(why))
    }

    /// A name: not empty, no control character.
    fn name(&self, text: &str) -> Result<String, NoNode> {
        if text.is_empty() || text.chars().any(char::is_control) {
            Err(self.refused("a name is empty or holds a control character"))
        } else {
            Ok(text.to_owned())
        }
    }

    /// A name that holds none of `forbidden` either.
    fn name_without(&self, text: &str, forbidden: char) -> Result<String, NoNode> {
        let name = self.name(text)?;
        if name.contains(forbidden) {
            Err(self.refused("a name holds a character its field cannot"))
        } else {
            Ok(name)
        }
    }

    fn path(&self, text: &str) -> Result<TreePath, NoNode> {
        TreePath::read(text).map_err(|_| self.refused("a path is not absolute in its one spelling"))
    }

    /// `name_version_architecture`, each in Debian's characters.
    fn package(&self, text: &str) -> Result<Package, NoNode> {
        let mut fields = text.split('_');
        let (Some(name), Some(version), Some(architecture), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(self.refused("a package is not name_version_architecture"));
        };
        if !debian_name(name) {
            return Err(self.refused("a package's name is not in Debian Policy's characters"));
        }
        if !version.starts_with(|first: char| first.is_ascii_digit())
            || !version
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || ".+~:-".contains(character))
        {
            return Err(self.refused("a package's version is not in Debian Policy's characters"));
        }
        if architecture.is_empty()
            || !architecture.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
        {
            return Err(self.refused("an architecture is not in Debian's characters"));
        }
        Ok(Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: architecture.to_owned(),
        })
    }

    /// `name@version`, in Cargo's characters.
    fn crate_identity(&self, text: &str) -> Result<Crate, NoNode> {
        let Some((name, version)) = text.split_once('@') else {
            return Err(self.refused("a crate is not name@version"));
        };
        let cargo = |text: &str, extra: &str| {
            !text.is_empty()
                && text
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || extra.contains(character))
        };
        if !cargo(name, "_-") || !cargo(version, ".+-") {
            return Err(self.refused("a crate's name or version is not in Cargo's characters"));
        }
        Ok(Crate {
            name: name.to_owned(),
            version: version.to_owned(),
        })
    }

    /// An identifier in decimal without a leading zero.
    fn identifier(&self, text: &str) -> Result<u32, NoNode> {
        decimal(text).ok_or_else(|| {
            self.refused("an identifier is no number in decimal without a leading zero")
        })
    }

    fn artefact(&self, rest: &str) -> Result<Artefact, NoNode> {
        Ok(match rest {
            "system" => Artefact::System,
            "initramfs" => Artefact::Initramfs,
            "uki" => Artefact::Uki,
            "disk" => Artefact::Disk,
            "virtual-machine" => Artefact::VirtualMachine,
            "test" => Artefact::Test,
            _ => match rest.strip_prefix("container:") {
                Some(name) => Artefact::Container(self.name(name)?),
                None => return Err(self.refused("no such artefact")),
            },
        })
    }

    fn intent(&self, rest: &str) -> Result<Intent, NoNode> {
        Ok(match rest {
            "base" => Intent::Base,
            "packages" => Intent::Packages,
            "desktop" => Intent::Desktop,
            "manual" => Intent::Manual,
            "kernel" => Intent::Kernel,
            "build" => Intent::Build,
            "test" => Intent::Test,
            _ => {
                let (kind, name) = self.split(rest, "no such root of intent")?;
                match kind {
                    "module" => Intent::Module(self.name(name)?),
                    "firmware" => Intent::Firmware(self.name(name)?),
                    _ => return Err(self.refused("no such root of intent")),
                }
            }
        })
    }

    fn component(&self, rest: &str) -> Result<Component, NoNode> {
        let (kind, identity) = self.split(rest, "no such component")?;
        Ok(match kind {
            "debian" => Component::Debian(self.package(identity)?),
            "local" => Component::Local(self.package(identity)?),
            "resource" => {
                let (word, object) = self.split(identity, "a resource names no object")?;
                let kind = ResourceKind::EVERY
                    .into_iter()
                    .find(|kind| kind.word() == word)
                    .ok_or_else(|| self.refused("no such kind of resource"))?;
                let object = self.object(object)?;
                if object.namespace() != kind.namespace() {
                    return Err(
                        self.refused("a resource of the kind is identified by no such object")
                    );
                }
                Component::Resource(Resource { kind, object })
            }
            "product" => Component::Product(self.name(identity)?),
            "crate" => Component::Crate(self.crate_identity(identity)?),
            _ => return Err(self.refused("no such component")),
        })
    }

    fn interface(&self, rest: &str) -> Result<Interface, NoNode> {
        let (word, key) = self.split(rest, "an interface names no namespace")?;
        let namespace = word
            .parse::<Namespace>()
            .ok()
            .filter(|namespace| namespace.needed())
            .ok_or_else(|| self.refused("no namespace of interfaces is so named"))?;
        Ok(match namespace {
            Namespace::Path => Interface::Path(self.path(key)?),
            Namespace::Soname => Interface::Soname(self.name_without(key, '/')?),
            Namespace::Slot => {
                let (family, key) = self.split(key, "a slot names no family")?;
                let family = Family::EVERY
                    .into_iter()
                    .find(|candidate| candidate.word() == family)
                    .ok_or_else(|| self.refused("no such family of plugins"))?;
                Interface::Slot(Slot {
                    family,
                    key: self.name(key)?,
                })
            }
            Namespace::Feature => {
                let (owner, name) = self.split(key, "a feature names no owner")?;
                Interface::Feature(Feature {
                    owner: self.name(owner)?,
                    name: self.name(name)?,
                })
            }
            Namespace::Firmware => Interface::Firmware(self.name(key)?),
            Namespace::Unit => Interface::Unit(self.name_without(key, '#')?),
            Namespace::Dbus => Interface::Dbus(self.name(key)?),
            Namespace::KernelModule => Interface::KernelModule(self.name(key)?),
            Namespace::Account => Interface::Account(self.name(key)?),
            Namespace::Group => Interface::Group(self.name(key)?),
            // `needed` leaves the package's namespace alone among these.
            _ => {
                if !debian_name(key) {
                    return Err(
                        self.refused("a package's name is not in Debian Policy's characters")
                    );
                }
                Interface::Package(key.to_owned())
            }
        })
    }

    fn object(&self, rest: &str) -> Result<Object, NoNode> {
        let (word, key) = self.split(rest, "an object names no namespace")?;
        let namespace = word
            .parse::<Namespace>()
            .ok()
            .filter(|namespace| namespace.claimed())
            .ok_or_else(|| self.refused("no namespace of objects is so named"))?;
        Ok(match namespace {
            Namespace::Path => Object::Path(self.path(key)?),
            Namespace::Key => {
                let (path, key) = key
                    .rsplit_once('#')
                    .ok_or_else(|| self.refused("a key is not path#key"))?;
                Object::Key {
                    path: self.path(path)?,
                    key: self.name(key)?,
                }
            }
            Namespace::Unit => match key.split_once('#') {
                None => Object::Unit {
                    name: self.name(key)?,
                    directive: None,
                },
                Some((name, directive)) => Object::Unit {
                    name: self.name(name)?,
                    directive: Some(self.name_without(directive, '#')?),
                },
            },
            Namespace::Dbus => Object::Dbus(self.name(key)?),
            Namespace::KernelModule => Object::KernelModule(self.name(key)?),
            Namespace::Account => Object::Account(self.name(key)?),
            Namespace::Group => Object::Group(self.name(key)?),
            Namespace::Uid => Object::Uid(self.identifier(key)?),
            Namespace::Gid => Object::Gid(self.identifier(key)?),
            Namespace::Sysctl => Object::Sysctl(self.name(key)?),
            Namespace::Cmdline => Object::Cmdline(self.name(key)?),
            Namespace::Alternative => Object::Alternative(self.name(key)?),
            Namespace::Tmpfiles => Object::Tmpfiles(self.path(key)?),
            // `claimed` leaves the socket's namespace alone among these.
            _ => {
                let (protocol, address) = self.split(key, "a socket names no protocol")?;
                let protocol = [Protocol::Tcp, Protocol::Udp]
                    .into_iter()
                    .find(|candidate| candidate.word() == protocol)
                    .ok_or_else(|| self.refused("no such protocol"))?;
                let address: SocketAddr = address
                    .parse()
                    .map_err(|_| self.refused("a socket's address and port cannot be read"))?;
                Object::Listen { protocol, address }
            }
        })
    }

    fn file(&self, rest: &str) -> Result<File, NoNode> {
        let (tree, path) = self.split(rest, "a file names no tree")?;
        let (tree, path) = match tree {
            "system" => (Tree::System, path),
            "initramfs" => (Tree::Initramfs, path),
            "esp" => (Tree::Esp, path),
            "container" => {
                let (name, path) = self.split(path, "a container's file names no path")?;
                (Tree::Container(self.name(name)?), path)
            }
            _ => return Err(self.refused("no such tree")),
        };
        Ok(File {
            tree,
            path: self.path(path)?,
        })
    }
}

/// Whether a text is a package's name in Debian Policy's characters
/// (5.6.1): two or more, lower-case letters, digits, `+`, `-` and `.`,
/// beginning with a letter or a digit.
fn debian_name(text: &str) -> bool {
    text.len() >= 2
        && text.starts_with(|first: char| first.is_ascii_lowercase() || first.is_ascii_digit())
        && text.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || "+-.".contains(character)
        })
}

impl Node {
    /// The node a text spells.
    ///
    /// # Errors
    ///
    /// [`NoNode`] for a text that spells no node.
    pub fn read(text: &str) -> Result<Self, NoNode> {
        let reader = Reader { text };
        let (kind, rest) = reader.split(text, "no kind of node is named")?;
        Ok(match kind {
            "artefact" => Self::Artefact(reader.artefact(rest)?),
            "intent" => Self::Intent(reader.intent(rest)?),
            "component" => Self::Component(reader.component(rest)?),
            "interface" => Self::Interface(reader.interface(rest)?),
            "object" => Self::Object(reader.object(rest)?),
            "file" => Self::File(reader.file(rest)?),
            _ => return Err(reader.refused("no such kind of node")),
        })
    }
}

impl atomos_graph::Canonical for Node {
    type Malformed = NoNode;

    fn canonical(&self) -> String {
        self.to_string()
    }

    fn read(text: &str) -> Result<Self, NoNode> {
        Self::read(text)
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::{
        Artefact, Component, Crate, Family, Feature, File, Intent, Interface, NoNode, Node, Object,
        Package, Protocol, Resource, ResourceKind, Slot, Tree,
    };
    use crate::namespace::{Namespace, Role};
    use crate::path::TreePath;

    fn path(text: &str) -> TreePath {
        TreePath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn package(name: &str, version: &str, architecture: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: architecture.to_owned(),
        }
    }

    fn address(text: &str) -> SocketAddr {
        text.parse()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// One node of every variant, with the text the module's table gives
    /// it: the oracle both ways.
    #[expect(
        clippy::too_many_lines,
        reason = "a table of one node of every variant, read best whole"
    )]
    fn every() -> Vec<(Node, &'static str)> {
        vec![
            (Node::Artefact(Artefact::System), "artefact:system"),
            (Node::Artefact(Artefact::Initramfs), "artefact:initramfs"),
            (Node::Artefact(Artefact::Uki), "artefact:uki"),
            (Node::Artefact(Artefact::Disk), "artefact:disk"),
            (
                Node::Artefact(Artefact::VirtualMachine),
                "artefact:virtual-machine",
            ),
            (Node::Artefact(Artefact::Test), "artefact:test"),
            (
                Node::Artefact(Artefact::Container("pki:ca".to_owned())),
                "artefact:container:pki:ca",
            ),
            (Node::Intent(Intent::Base), "intent:base"),
            (
                Node::Intent(Intent::Module("networks".to_owned())),
                "intent:module:networks",
            ),
            (Node::Intent(Intent::Packages), "intent:packages"),
            (Node::Intent(Intent::Desktop), "intent:desktop"),
            (Node::Intent(Intent::Manual), "intent:manual"),
            (Node::Intent(Intent::Kernel), "intent:kernel"),
            (
                Node::Intent(Intent::Firmware("gpu".to_owned())),
                "intent:firmware:gpu",
            ),
            (Node::Intent(Intent::Build), "intent:build"),
            (Node::Intent(Intent::Test), "intent:test"),
            (
                Node::Component(Component::Debian(package("libssl3t64", "3.5.1-1", "amd64"))),
                "component:debian:libssl3t64_3.5.1-1_amd64",
            ),
            (
                Node::Component(Component::Local(package(
                    "atomos-keyring",
                    "1:0.1.0+g1a2b~1",
                    "amd64",
                ))),
                "component:local:atomos-keyring_1:0.1.0+g1a2b~1_amd64",
            ),
            (
                Node::Component(Component::Resource(Resource {
                    kind: ResourceKind::File,
                    object: Object::Path(path("/etc/hosts")),
                })),
                "component:resource:file:path:/etc/hosts",
            ),
            (
                Node::Component(Component::Product("ldconfig".to_owned())),
                "component:product:ldconfig",
            ),
            (
                Node::Component(Component::Crate(Crate {
                    name: "serde_json".to_owned(),
                    version: "1.0.145+x-1".to_owned(),
                })),
                "component:crate:serde_json@1.0.145+x-1",
            ),
            (
                Node::Interface(Interface::Path(path("/usr/bin/env"))),
                "interface:path:/usr/bin/env",
            ),
            (
                Node::Interface(Interface::Soname("libssl.so.3".to_owned())),
                "interface:soname:libssl.so.3",
            ),
            (
                Node::Interface(Interface::Slot(Slot {
                    family: Family::Gst,
                    key: "element:pulsesrc".to_owned(),
                })),
                "interface:slot:gst:element:pulsesrc",
            ),
            (
                Node::Interface(Interface::Feature(Feature {
                    owner: "systemd".to_owned(),
                    name: "tpm2".to_owned(),
                })),
                "interface:feature:systemd:tpm2",
            ),
            (
                Node::Interface(Interface::Firmware("i915/tgl_dmc.bin".to_owned())),
                "interface:firmware:i915/tgl_dmc.bin",
            ),
            (
                Node::Interface(Interface::Unit("dbus.socket".to_owned())),
                "interface:unit:dbus.socket",
            ),
            (
                Node::Interface(Interface::Dbus("org.freedesktop.login1".to_owned())),
                "interface:dbus:org.freedesktop.login1",
            ),
            (
                Node::Interface(Interface::KernelModule("dm_verity".to_owned())),
                "interface:kmod:dm_verity",
            ),
            (
                Node::Interface(Interface::Account("unbound".to_owned())),
                "interface:account:unbound",
            ),
            (
                Node::Interface(Interface::Group("render".to_owned())),
                "interface:group:render",
            ),
            (
                Node::Interface(Interface::Package("logind".to_owned())),
                "interface:package:logind",
            ),
            (
                Node::Object(Object::Path(path("/etc/motd"))),
                "object:path:/etc/motd",
            ),
            (
                Node::Object(Object::Key {
                    path: path("/etc/a#b.conf"),
                    key: "Section.name".to_owned(),
                }),
                "object:key:/etc/a#b.conf#Section.name",
            ),
            (
                Node::Object(Object::Unit {
                    name: "getty@tty1.service".to_owned(),
                    directive: None,
                }),
                "object:unit:getty@tty1.service",
            ),
            (
                Node::Object(Object::Unit {
                    name: "nftables.service".to_owned(),
                    directive: Some("Service.ExecStart".to_owned()),
                }),
                "object:unit:nftables.service#Service.ExecStart",
            ),
            (
                Node::Object(Object::Dbus("org.freedesktop.NetworkManager".to_owned())),
                "object:dbus:org.freedesktop.NetworkManager",
            ),
            (
                Node::Object(Object::KernelModule("usb_storage".to_owned())),
                "object:kmod:usb_storage",
            ),
            (
                Node::Object(Object::Account("kea".to_owned())),
                "object:account:kea",
            ),
            (
                Node::Object(Object::Group("kea".to_owned())),
                "object:group:kea",
            ),
            (Node::Object(Object::Uid(0)), "object:uid:0"),
            (
                Node::Object(Object::Gid(4_294_967_295)),
                "object:gid:4294967295",
            ),
            (
                Node::Object(Object::Sysctl("net.ipv4.ip_forward".to_owned())),
                "object:sysctl:net.ipv4.ip_forward",
            ),
            (
                Node::Object(Object::Cmdline("console".to_owned())),
                "object:cmdline:console",
            ),
            (
                Node::Object(Object::Alternative("editor".to_owned())),
                "object:alternative:editor",
            ),
            (
                Node::Object(Object::Tmpfiles(path("/var/lib/kea"))),
                "object:tmpfiles:/var/lib/kea",
            ),
            (
                Node::Object(Object::Listen {
                    protocol: Protocol::Tcp,
                    address: address("[::]:22"),
                }),
                "object:listen:tcp:[::]:22",
            ),
            (
                Node::Object(Object::Listen {
                    protocol: Protocol::Udp,
                    address: address("0.0.0.0:53"),
                }),
                "object:listen:udp:0.0.0.0:53",
            ),
            (
                Node::File(File {
                    tree: Tree::System,
                    path: path("/usr/bin/env"),
                }),
                "file:system:/usr/bin/env",
            ),
            (
                Node::File(File {
                    tree: Tree::Initramfs,
                    path: path("/init"),
                }),
                "file:initramfs:/init",
            ),
            (
                Node::File(File {
                    tree: Tree::Esp,
                    path: path("/EFI/Linux/atomos.efi"),
                }),
                "file:esp:/EFI/Linux/atomos.efi",
            ),
            (
                Node::File(File {
                    tree: Tree::Container("ca".to_owned()),
                    path: path("/bin:x"),
                }),
                "file:container:ca:/bin:x",
            ),
        ]
    }

    #[test]
    fn every_node_has_the_text_the_table_gives_and_reads_back_as_itself() {
        for (node, text) in every() {
            assert_eq!(node.to_string(), text);
            assert_eq!(<Node as atomos_graph::Canonical>::canonical(&node), text);
            assert_eq!(Node::read(text), Ok(node.clone()), "{text}");
            assert_eq!(<Node as atomos_graph::Canonical>::read(text), Ok(node));
        }
    }

    #[test]
    fn interfaces_and_objects_are_in_the_namespaces_the_table_gives_them() {
        // Oracle: the one table of namespaces; every interface's namespace
        // may be needed, every object's claimed, and the node kinds cover
        // every namespace of either role.
        let mut needed: Vec<Namespace> = Vec::new();
        let mut claimed: Vec<Namespace> = Vec::new();
        for (node, _) in every() {
            match node {
                Node::Interface(interface) => needed.push(interface.namespace()),
                Node::Object(object) => claimed.push(object.namespace()),
                _ => {}
            }
        }
        needed.dedup();
        claimed.dedup();
        let expected = |role: Role| -> Vec<Namespace> {
            Namespace::EVERY
                .into_iter()
                .filter(|namespace| namespace.role() == role || namespace.role() == Role::Both)
                .collect()
        };
        assert_eq!(needed, expected(Role::Interface));
        assert_eq!(claimed, expected(Role::Object));
    }

    #[test]
    fn a_resource_of_each_kind_is_identified_by_an_object_of_its_namespace() {
        let namespaces: Vec<(&str, &str)> = ResourceKind::EVERY
            .into_iter()
            .map(|kind| (kind.word(), kind.namespace().word()))
            .collect();
        assert_eq!(
            namespaces,
            [
                ("file", "path"),
                ("directory", "path"),
                ("link", "path"),
                ("unit", "unit"),
                ("drop-in", "path"),
                ("enablement", "path"),
                ("account", "account"),
                ("group", "group"),
                ("sysctl", "sysctl"),
                ("kmod", "kmod"),
                ("cmdline", "cmdline"),
                ("tmpfiles", "tmpfiles"),
            ]
        );
        for kind in ResourceKind::EVERY {
            let text = format!("component:resource:{}:sysctl:vm.swappiness", kind.word());
            assert_eq!(
                Node::read(&text).is_ok(),
                kind == ResourceKind::Sysctl,
                "{text}"
            );
        }
        let families: Vec<&str> = Family::EVERY.into_iter().map(Family::word).collect();
        assert_eq!(
            families,
            [
                "pam", "nss", "gconv", "egl", "vulkan", "gbm", "gio", "gtk", "pixbuf", "p11",
                "spa", "gst"
            ]
        );
    }

    /// One breaker for each way a text spells no node, each said.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of every refusal, read best whole"
    )]
    fn a_text_that_spells_no_node_is_refused_saying_why() {
        let cases = [
            ("artefact", "no kind of node is named"),
            ("thing:x", "no such kind of node"),
            ("artefact:laptop", "no such artefact"),
            (
                "artefact:container:",
                "a name is empty or holds a control character",
            ),
            ("intent:nothing", "no such root of intent"),
            ("intent:role:x", "no such root of intent"),
            (
                "intent:module:\u{7}",
                "a name is empty or holds a control character",
            ),
            ("component:debian", "no such component"),
            ("component:flatpak:x", "no such component"),
            (
                "component:debian:libc6_2.41",
                "a package is not name_version_architecture",
            ),
            (
                "component:debian:a_1_amd64_x",
                "a package is not name_version_architecture",
            ),
            (
                "component:debian:Libc6_2.41_amd64",
                "a package's name is not in Debian Policy's characters",
            ),
            (
                "component:debian:x_2.41_amd64",
                "a package's name is not in Debian Policy's characters",
            ),
            (
                "component:debian:libc6_v2.41_amd64",
                "a package's version is not in Debian Policy's characters",
            ),
            (
                "component:debian:libc6_2.41!_amd64",
                "a package's version is not in Debian Policy's characters",
            ),
            (
                "component:debian:libc6_2.41_",
                "an architecture is not in Debian's characters",
            ),
            (
                "component:debian:libc6_2.41_AMD64",
                "an architecture is not in Debian's characters",
            ),
            ("component:resource:file", "a resource names no object"),
            (
                "component:resource:script:path:/x",
                "no such kind of resource",
            ),
            (
                "component:resource:file:sysctl:a",
                "a resource of the kind is identified by no such object",
            ),
            ("component:crate:serde", "a crate is not name@version"),
            (
                "component:crate:se rde@1.0",
                "a crate's name or version is not in Cargo's characters",
            ),
            (
                "component:crate:serde@",
                "a crate's name or version is not in Cargo's characters",
            ),
            ("interface:soname", "an interface names no namespace"),
            ("interface:uid:0", "no namespace of interfaces is so named"),
            (
                "interface:path:usr/bin",
                "a path is not absolute in its one spelling",
            ),
            (
                "interface:soname:lib/x.so",
                "a name holds a character its field cannot",
            ),
            ("interface:slot:pam", "a slot names no family"),
            ("interface:slot:kde:x", "no such family of plugins"),
            ("interface:feature:systemd", "a feature names no owner"),
            (
                "interface:unit:a#b",
                "a name holds a character its field cannot",
            ),
            (
                "interface:package:X",
                "a package's name is not in Debian Policy's characters",
            ),
            ("object:uid", "an object names no namespace"),
            ("object:package:x", "no namespace of objects is so named"),
            ("object:key:/etc/x", "a key is not path#key"),
            (
                "object:unit:a#b#c",
                "a name holds a character its field cannot",
            ),
            (
                "object:uid:01",
                "an identifier is no number in decimal without a leading zero",
            ),
            (
                "object:gid:4294967296",
                "an identifier is no number in decimal without a leading zero",
            ),
            (
                "object:uid:-1",
                "an identifier is no number in decimal without a leading zero",
            ),
            ("object:listen:tcp", "a socket names no protocol"),
            ("object:listen:sctp:[::]:1", "no such protocol"),
            (
                "object:listen:tcp:localhost:22",
                "a socket's address and port cannot be read",
            ),
            ("file:system", "a file names no tree"),
            ("file:boot:/x", "no such tree"),
            ("file:container:ca", "a container's file names no path"),
            (
                "file:system:/x/",
                "a path is not absolute in its one spelling",
            ),
        ];
        for (text, why) in cases {
            assert_eq!(
                Node::read(text),
                Err(NoNode {
                    text: text.to_owned(),
                    why
                }),
                "{text}"
            );
        }
        assert_eq!(
            Node::read("thing:x").map_err(|error| error.to_string()),
            Err("\"thing:x\" is no node of the composition: no such kind of node".to_owned())
        );
    }

    #[test]
    fn protocols_are_written_by_their_words() {
        assert_eq!((Protocol::Tcp.word(), Protocol::Udp.word()), ("tcp", "udp"));
    }
}
