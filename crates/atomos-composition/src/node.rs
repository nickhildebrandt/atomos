// SPDX-License-Identifier: Apache-2.0

//! The composition's nodes (decision 0264's node table, as decision 0275
//! point 5 amends it): artefacts, roots of intent, components, interfaces,
//! owned objects and files, each with one text.
//!
//! A node's text says its kind first and its identity after it, each
//! field in the spelling its own ecosystem uses -- Debian's
//! `name_version_architecture`, Cargo's `name@version`, a recipe's
//! `name@version` in the line's grammar, a key as its namespace's word and
//! its value:
//!
//! | Node | Text |
//! |---|---|
//! | artefact | `artefact:system`, `artefact:container:<name>` |
//! | root of intent | `intent:base`, `intent:module:<instance>`, `intent:firmware:<category>` |
//! | Debian package | `component:debian:libssl3t64_3.5.1-1_amd64` |
//! | atomos's own package | `component:local:systemd@263` |
//! | a module's resource | `component:resource:file:path:/etc/hosts` |
//! | build product | `component:product:<step>` |
//! | crate | `component:crate:serde@1.0.228` |
//! | interface | `interface:soname:libssl.so.3`, `interface:slot:pam:pam_systemd.so` |
//! | owned object | `object:sysctl:net.ipv4.ip_forward`, `object:listen:inet:host:tcp/22:[::]` ([`Object`]) |
//! | file | `file:system:/usr/bin/env` |
//!
//! Only the last field of a text may hold a `:`; the fields before it are
//! names that hold none.

use std::fmt;

use atomos_objects::{
    Aggregate, DbusName, Invalid, ModuleName, Name, Namespace, NormalPath, Object, PackageName,
    RecipeName, RecipeVersion, TreePath, UnitName,
};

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
    /// What one resource decides exclusively, or an owner composes from
    /// contributions (decision 0275 point 5 (a)).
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
    /// A firmware category the configuration derives, by its name (Q-466).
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
    /// A package atomos builds: its own programs and a recipe's output, by
    /// what it is built from ([`Recipe`]).
    Local(Recipe),
    /// What a module declared, identified by the object it claims: the
    /// "module output" of decision 0264, as decision 0275 point 5 (c)
    /// makes it a resource.
    Resource(ResourceIdentity),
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

/// What atomos builds a package from: a recipe of the line, by its name and
/// its version, each read by the one test the recipe format reads it by
/// ([`atomos_objects::recipe_name`], [`atomos_objects::recipe_version`]),
/// so that every recipe the line holds is spelled, and none of either
/// holds a `@`, a `:` or anything a record's line is cut at. One
/// architecture, the line's, which the text leaves unsaid.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Recipe {
    /// Its name.
    pub name: RecipeName,
    /// Its version.
    pub version: RecipeVersion,
}

/// A crate's identity, as Cargo's lock names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Crate {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
}

/// A resource as a component of the composition: its kind and the object
/// it is identified by (decision 0275 point 1), which it claims. Its
/// parameters are the declaration's ([`crate::Resource`]), whose
/// [`crate::Resource::identity`] this is.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResourceIdentity {
    /// Its kind.
    pub kind: ResourceKind,
    /// The object it is identified by, in its kind's namespace
    /// ([`ResourceKind::namespace`]).
    pub object: Object,
}

/// The closed set of resource kinds (decision 0275 point 2): what an image
/// holds, the aggregates' owners and contributions, an edit of a file's
/// key, a download and the opaque command. A kind is written with its
/// namespace's word where the two name one thing (`kmod`, `cmdline`).
///
/// **No package kind, deliberately.** `package` is an interface only
/// ([`Namespace::Package`]), never an owned object: a package is shared, so
/// two modules that both want libc6 agree rather than contradict, as two
/// exclusive claims would. A module that wants a package states a need on
/// `interface:package:<name>`, which the package installed meets (decision
/// 0264, amending 0275 point 1's list of claimed namespaces); recipes and
/// their sources are atomos-recipe's.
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
    /// A firewall's opening of a port, contributed to the ruleset.
    Opening,
    /// A credential the keyring hands a unit, contributed to its table.
    Credential,
    /// A unit whose failure fails the boot's assessment.
    BootCritical,
    /// An aggregate's owner.
    Owns,
    /// A structured edit of one key of a file.
    Edit,
    /// A download, pinned by the lock.
    Download,
    /// The opaque command (decision 0275 point 8).
    Command,
}

impl ResourceKind {
    /// Every kind, once.
    pub const EVERY: [Self; 19] = [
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
        Self::Opening,
        Self::Credential,
        Self::BootCritical,
        Self::Owns,
        Self::Edit,
        Self::Download,
        Self::Command,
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
            Self::Opening => "opening",
            Self::Credential => "credential",
            Self::BootCritical => "boot-critical",
            Self::Owns => "owns",
            Self::Edit => "edit",
            Self::Download => "download",
            Self::Command => "command",
        }
    }

    /// The namespace of the object a resource of the kind is identified
    /// by: a file, a directory, a link, a drop-in and an enablement by
    /// their path, an edit by its key, an opening by its socket, a
    /// boot-critical unit by its unit, an owner by its aggregate, the
    /// others by the object they are. A download and a command are
    /// identified by no object -- a blob of the cache, a program run -- so
    /// they are no component of a composition; what a command leaves in
    /// the tree is lifted into resources of their own (roadmap M15.95).
    #[must_use]
    pub fn namespace(self) -> Option<Namespace> {
        Some(match self {
            Self::File | Self::Directory | Self::Link | Self::DropIn | Self::Enablement => {
                Namespace::Path
            }
            Self::Unit | Self::BootCritical => Namespace::Unit,
            Self::Account => Namespace::Account,
            Self::Group => Namespace::Group,
            Self::Sysctl => Namespace::Sysctl,
            Self::KernelModule => Namespace::KernelModule,
            Self::Cmdline => Namespace::Cmdline,
            Self::Tmpfiles => Namespace::Tmpfiles,
            Self::Opening => Namespace::Listen,
            Self::Credential => Namespace::Credential,
            Self::Owns => Namespace::Aggregate,
            Self::Edit => Namespace::Key,
            Self::Download | Self::Command => return None,
        })
    }

    /// The aggregate a resource of the kind contributes the object it is
    /// identified by to, where it does not claim that object exclusively:
    /// an account, a group and its identifier to the accounts, a parameter
    /// to the command line, an opening to the firewall, a credential to the
    /// credentials, a boot-critical unit to boot assessment. Others of
    /// these kinds contribute beside it, and one exclusive claimant may
    /// hold the object too: a unit and its being boot-critical are two
    /// resources, never a contradiction (the review's finding D4).
    #[must_use]
    pub const fn aggregate(self) -> Option<Aggregate> {
        match self {
            Self::Account | Self::Group => Some(Aggregate::Accounts),
            Self::Cmdline => Some(Aggregate::Cmdline),
            Self::Opening => Some(Aggregate::Firewall),
            Self::Credential => Some(Aggregate::Credentials),
            Self::BootCritical => Some(Aggregate::BootAssessment),
            Self::File
            | Self::Directory
            | Self::Link
            | Self::Unit
            | Self::DropIn
            | Self::Enablement
            | Self::Sysctl
            | Self::KernelModule
            | Self::Tmpfiles
            | Self::Owns
            | Self::Edit
            | Self::Download
            | Self::Command => None,
        }
    }
}

/// An interface: what a need names and providers meet (decision 0264).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Interface {
    /// A path, in the one spelling the root's links give it.
    Path(NormalPath),
    /// A shared object by its soname.
    Soname(String),
    /// A plugin slot.
    Slot(Slot),
    /// A feature of a `.note.dlopen`.
    Feature(Feature),
    /// A firmware file, by its name beneath the firmware directory.
    Firmware(String),
    /// A unit.
    Unit(UnitName),
    /// A D-Bus name on its bus.
    Dbus(DbusName),
    /// A kernel module.
    KernelModule(ModuleName),
    /// An account.
    Account(Name),
    /// A group.
    Group(Name),
    /// A package name, real or virtual.
    Package(PackageName),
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
    /// PipeWire's SPA plugins, by the factories they make.
    Spa,
    /// PipeWire's modules, which its configuration loads.
    Pipewire,
    /// WirePlumber's modules, which its configuration's components load.
    Wireplumber,
    /// GStreamer's elements.
    Gst,
    /// gettext's message catalogues, by their text domains: what
    /// `bindtextdomain(3)` finds as `<locale>/<category>/<domain>.mo` below
    /// the locale directory, in any language (planreconcile: the Clocks'
    /// place names are libgweather's domain).
    Gettext,
}

impl Family {
    /// Every family, once.
    pub const EVERY: [Self; 15] = [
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
        Self::Pipewire,
        Self::Wireplumber,
        Self::Gst,
        Self::Gettext,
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
            Self::Pipewire => "pipewire",
            Self::Wireplumber => "wireplumber",
            Self::Gst => "gst",
            Self::Gettext => "gettext",
        }
    }
}

impl Slot {
    /// The slot of GIO's extension point `point`: the point's name without
    /// GIO's own prefix `gio-`, which the family says -- `gio-tls-backend`
    /// is `gio:tls-backend`, `gsettings-backend` is `gio:gsettings-backend`.
    #[must_use]
    pub fn gio(point: &str) -> Self {
        Self {
            family: Family::Gio,
            key: point.strip_prefix("gio-").unwrap_or(point).to_owned(),
        }
    }
}

/// A role a plugin plays that a need names without naming the plugin
/// (research depmodel §5.2, §5.6): its slot's members are every package
/// with a working entry of the role -- a manifest read whose plugin is
/// held, a module a cache lists, a backend where its loader finds it -- so
/// that `egl:vendor` is met by any vendor and no need names one driver.
/// The one place the roles' slots are spelled; a plugin's own slot never
/// takes a role's key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginRole {
    /// An EGL vendor glvnd loads: `egl:vendor`.
    EglVendor,
    /// A Vulkan driver the loader loads: `vulkan:icd`.
    VulkanDriver,
    /// A GBM backend libgbm loads: `gbm:backend`.
    GbmBackend,
    /// A PKCS #11 module p11-kit loads: `p11:module`.
    P11Module,
    /// A media backend GTK loads: `gtk:media-backend`.
    GtkMediaBackend,
}

impl PluginRole {
    /// Every role, once.
    pub const EVERY: [Self; 5] = [
        Self::EglVendor,
        Self::VulkanDriver,
        Self::GbmBackend,
        Self::P11Module,
        Self::GtkMediaBackend,
    ];

    /// The role's slot.
    #[must_use]
    pub fn slot(self) -> Slot {
        let (family, key) = match self {
            Self::EglVendor => (Family::Egl, "vendor"),
            Self::VulkanDriver => (Family::Vulkan, "icd"),
            Self::GbmBackend => (Family::Gbm, "backend"),
            Self::P11Module => (Family::P11, "module"),
            Self::GtkMediaBackend => (Family::Gtk, "media-backend"),
        };
        Slot {
            family,
            key: key.to_owned(),
        }
    }
}

/// A feature a program's `.note.dlopen` names: `systemd:tpm`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Feature {
    /// Whose feature: the upstream project whose release ships the noted
    /// library (`systemd`), never the name of a package or a recipe, so
    /// that one split or renamed keeps owning it.
    pub owner: String,
    /// The feature's name.
    pub name: String,
}

/// A file: its tree and its path in it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct File {
    /// The tree it is in.
    pub tree: Tree,
    /// Its path there; in the system tree in the one spelling the root's
    /// links give it ([`NormalPath`]), as every path of it is claimed.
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
                Component::Local(recipe) => write!(
                    formatter,
                    "component:local:{}@{}",
                    recipe.name, recipe.version
                ),
                Component::Resource(resource) => write!(
                    formatter,
                    "component:resource:{}:{}",
                    resource.kind.word(),
                    resource.object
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
                    Interface::Soname(name) | Interface::Firmware(name) => name.clone(),
                    Interface::Unit(unit) => unit.to_string(),
                    Interface::Dbus(name) => name.to_string(),
                    Interface::KernelModule(name) => name.to_string(),
                    Interface::Account(name) | Interface::Group(name) => name.to_string(),
                    Interface::Package(name) => name.to_string(),
                };
                write!(
                    formatter,
                    "interface:{}:{key}",
                    interface.namespace().word()
                )
            }
            Self::Object(object) => write!(formatter, "object:{object}"),
            Self::File(file) => match &file.tree {
                Tree::System => write!(formatter, "file:system:{}", file.path),
                Tree::Initramfs => write!(formatter, "file:initramfs:{}", file.path),
                Tree::Esp => write!(formatter, "file:esp:{}", file.path),
                Tree::Container(name) => write!(formatter, "file:container:{name}:{}", file.path),
            },
        }
    }
}

atomos_error::error! {
    /// Why a text is no node.
    #[error("\"{text}\" is no node of the composition: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoNode {
        /// The whole text.
        pub text: String,
        /// What is wrong with it.
        pub why: &'static str,
    }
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
        if PackageName::read(name).is_err() {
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

    /// `name@version`, in the line's grammar: as neither holds a `@`, the
    /// first is the one.
    fn recipe(&self, text: &str) -> Result<Recipe, NoNode> {
        let Some((name, version)) = text.split_once('@') else {
            return Err(self.refused("a recipe is not name@version"));
        };
        Ok(Recipe {
            name: self.valid(RecipeName::read(name))?,
            version: self.valid(RecipeVersion::read(version))?,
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

    /// A value of a validated type, its refusal naming the whole text.
    fn valid<T>(&self, value: Result<T, Invalid>) -> Result<T, NoNode> {
        value.map_err(|error| self.refused(error.why))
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
            "local" => Component::Local(self.recipe(identity)?),
            "resource" => {
                let (word, object) = self.split(identity, "a resource names no object")?;
                let kind = ResourceKind::EVERY
                    .into_iter()
                    .find(|kind| kind.word() == word)
                    .ok_or_else(|| self.refused("no such kind of resource"))?;
                let object = self.valid(Object::read(object))?;
                if kind.namespace() != Some(object.namespace()) {
                    return Err(
                        self.refused("a resource of the kind is identified by no such object")
                    );
                }
                Component::Resource(ResourceIdentity { kind, object })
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
            Namespace::Path => {
                Interface::Path(self.valid(NormalPath::read(key).map_err(|error| Invalid {
                    what: "path",
                    why: error.why,
                }))?)
            }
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
            Namespace::Unit => Interface::Unit(self.valid(UnitName::read(key))?),
            Namespace::Dbus => Interface::Dbus(self.valid(DbusName::read(key))?),
            Namespace::KernelModule => Interface::KernelModule(self.valid(ModuleName::read(key))?),
            Namespace::Account => Interface::Account(self.valid(Name::read(key))?),
            Namespace::Group => Interface::Group(self.valid(Name::read(key))?),
            // `needed` leaves the package's namespace alone among these.
            _ => Interface::Package(self.valid(PackageName::read(key))?),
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
        let path = self.path(path)?;
        if tree == Tree::System && NormalPath::from(path.clone()).path() != &path {
            return Err(
                self.refused("a file of the system tree is not in the merged /usr's one spelling")
            );
        }
        Ok(File { tree, path })
    }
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
            "object" => Self::Object(reader.valid(Object::read(rest))?),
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
    use atomos_objects::{
        DbusName, Invalid, ModuleName, Name, Namespace, NormalPath, Object, PackageName,
        RecipeName, RecipeVersion, Role, TreePath, UnitName, recipe_name, recipe_version,
    };
    use proptest::prelude::{any, prop, prop_assert, prop_assert_eq, proptest};

    use super::{
        Artefact, Component, Crate, Family, Feature, File, Intent, Interface, NoNode, Node,
        Package, PluginRole, Recipe, ResourceIdentity, ResourceKind, Slot, Tree,
    };

    /// What the composition's text form is cut at: a node's fields' `:`, a
    /// recipe's `@`, and the record's tab, line feed and escape.
    const SEPARATORS: [char; 5] = [':', '@', '\t', '\n', '\\'];

    fn path(text: &str) -> TreePath {
        TreePath::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn normal(text: &str) -> NormalPath {
        NormalPath::from(path(text))
    }

    /// The object a text spells, read by its own reader.
    fn object(text: &str) -> Object {
        Object::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn valid<T>(value: Result<T, Invalid>) -> T {
        value.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    fn package(name: &str, version: &str, architecture: &str) -> Package {
        Package {
            name: name.to_owned(),
            version: version.to_owned(),
            architecture: architecture.to_owned(),
        }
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
                Node::Component(Component::Local(Recipe {
                    name: valid(RecipeName::read("libx11-6")),
                    version: valid(RecipeVersion::read("2.41+dfsg_1~rc1-3")),
                })),
                "component:local:libx11-6@2.41+dfsg_1~rc1-3",
            ),
            (
                Node::Component(Component::Resource(ResourceIdentity {
                    kind: ResourceKind::File,
                    object: Object::Path(normal("/etc/hosts")),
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
                Node::Interface(Interface::Path(normal("/usr/bin/env"))),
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
                Node::Interface(Interface::Unit(valid(UnitName::read("dbus.socket")))),
                "interface:unit:dbus.socket",
            ),
            (
                Node::Interface(Interface::Dbus(valid(DbusName::read(
                    "system:org.freedesktop.login1",
                )))),
                "interface:dbus:system:org.freedesktop.login1",
            ),
            (
                Node::Interface(Interface::KernelModule(valid(ModuleName::read(
                    "dm_verity",
                )))),
                "interface:kmod:dm_verity",
            ),
            (
                Node::Interface(Interface::Account(valid(Name::read("unbound")))),
                "interface:account:unbound",
            ),
            (
                Node::Interface(Interface::Group(valid(Name::read("render")))),
                "interface:group:render",
            ),
            (
                Node::Interface(Interface::Package(valid(PackageName::read("logind")))),
                "interface:package:logind",
            ),
            (
                Node::Object(object("path:/etc/motd")),
                "object:path:/etc/motd",
            ),
            (
                Node::Object(object("path:/srv/data/")),
                "object:path:/srv/data/",
            ),
            (Node::Object(object("path://")), "object:path://"),
            (
                Node::Object(object("key:/etc/a#b.conf#Section.name")),
                "object:key:/etc/a#b.conf#Section.name",
            ),
            (
                Node::Object(object("unit:getty@tty1.service")),
                "object:unit:getty@tty1.service",
            ),
            (
                Node::Object(object("unit:nftables.service#Service.ExecStart")),
                "object:unit:nftables.service#Service.ExecStart",
            ),
            (
                Node::Object(object("unit:logind.conf#Login.HandleLidSwitch")),
                "object:unit:logind.conf#Login.HandleLidSwitch",
            ),
            (
                Node::Object(object("unit:99-default.link#Link.NamePolicy")),
                "object:unit:99-default.link#Link.NamePolicy",
            ),
            (
                Node::Object(object("dbus:system:org.freedesktop.NetworkManager")),
                "object:dbus:system:org.freedesktop.NetworkManager",
            ),
            (
                Node::Object(object("dbus:session:org.gnome.Shell")),
                "object:dbus:session:org.gnome.Shell",
            ),
            (
                Node::Object(object("kmod:usb_storage")),
                "object:kmod:usb_storage",
            ),
            (
                Node::Object(object("kmod:usb_storage#options")),
                "object:kmod:usb_storage#options",
            ),
            (Node::Object(object("account:kea")), "object:account:kea"),
            (Node::Object(object("group:kea")), "object:group:kea"),
            (
                Node::Object(object("group:video#alice")),
                "object:group:video#alice",
            ),
            (Node::Object(object("uid:0")), "object:uid:0"),
            (
                Node::Object(object("gid:4294967295")),
                "object:gid:4294967295",
            ),
            (
                Node::Object(object("sysctl:net.ipv4.ip_forward")),
                "object:sysctl:net.ipv4.ip_forward",
            ),
            (
                Node::Object(object("cmdline:console")),
                "object:cmdline:console",
            ),
            (
                Node::Object(object("alternative:editor")),
                "object:alternative:editor",
            ),
            (
                Node::Object(object("tmpfiles:/var/lib/kea")),
                "object:tmpfiles:/var/lib/kea",
            ),
            (
                Node::Object(object("listen:inet:host:tcp/22:[::]")),
                "object:listen:inet:host:tcp/22:[::]",
            ),
            (
                Node::Object(object("listen:unix:/run/x.socket")),
                "object:listen:unix:/run/x.socket",
            ),
            (
                Node::Object(object("control:dhcpv4@lan")),
                "object:control:dhcpv4@lan",
            ),
            (
                Node::Object(object("credential:kea-dhcp4.service#tsig")),
                "object:credential:kea-dhcp4.service#tsig",
            ),
            (
                Node::Object(object("aggregate:accounts")),
                "object:aggregate:accounts",
            ),
            (
                Node::Object(object("aggregate:drop-ins:nftables.service")),
                "object:aggregate:drop-ins:nftables.service",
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
        // Oracle: decision 0275 point 1, the kind's identifying object, and
        // the closed set of point 2.
        let namespaces: Vec<(&str, Option<&str>)> = ResourceKind::EVERY
            .into_iter()
            .map(|kind| (kind.word(), kind.namespace().map(Namespace::word)))
            .collect();
        assert_eq!(
            namespaces,
            [
                ("file", Some("path")),
                ("directory", Some("path")),
                ("link", Some("path")),
                ("unit", Some("unit")),
                ("drop-in", Some("path")),
                ("enablement", Some("path")),
                ("account", Some("account")),
                ("group", Some("group")),
                ("sysctl", Some("sysctl")),
                ("kmod", Some("kmod")),
                ("cmdline", Some("cmdline")),
                ("tmpfiles", Some("tmpfiles")),
                ("opening", Some("listen")),
                ("credential", Some("credential")),
                ("boot-critical", Some("unit")),
                ("owns", Some("aggregate")),
                ("edit", Some("key")),
                ("download", None),
                ("command", None),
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
                "pam",
                "nss",
                "gconv",
                "egl",
                "vulkan",
                "gbm",
                "gio",
                "gtk",
                "pixbuf",
                "p11",
                "spa",
                "pipewire",
                "wireplumber",
                "gst",
                "gettext"
            ]
        );
    }

    /// Verifies: REQ-IMAGE-336. Technique: partition. Oracle: specification.
    /// Every role a need names without naming a plugin has its slot spelled
    /// as research depmodel §5.2 and §5.6 spell it, and each is a node the
    /// record reads back; GIO's extension points lose GIO's own prefix and
    /// keep any other. Held to: depmodel's table of typed needs.
    #[test]
    fn every_role_s_slot_is_spelled_as_the_needs_name_it() {
        let slots: Vec<String> = PluginRole::EVERY
            .into_iter()
            .map(|role| Node::Interface(Interface::Slot(role.slot())).to_string())
            .collect();
        assert_eq!(
            slots,
            [
                "interface:slot:egl:vendor",
                "interface:slot:vulkan:icd",
                "interface:slot:gbm:backend",
                "interface:slot:p11:module",
                "interface:slot:gtk:media-backend",
            ]
        );
        for text in &slots {
            assert_eq!(&Node::read(text).expect("a node").to_string(), text);
        }
        for (point, key) in [
            ("gio-tls-backend", "tls-backend"),
            ("gsettings-backend", "gsettings-backend"),
            ("gio", "gio"),
        ] {
            assert_eq!(
                Slot::gio(point),
                Slot {
                    family: Family::Gio,
                    key: key.to_owned()
                }
            );
        }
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
            ("component:local:systemd", "a recipe is not name@version"),
            (
                "component:local:systemd_263_amd64",
                "a recipe is not name@version",
            ),
            (
                "component:local:Systemd@263",
                "it is not lower-case letters, digits and single hyphens, beginning with a \
                 letter and ending in none of -, at most 64 characters",
            ),
            (
                "component:local:systemd@263@1",
                "it is not ASCII letters, digits and . _ + ~ -, beginning with a letter or a \
                 digit, at most 128 characters",
            ),
            (
                "component:local:systemd@1:263",
                "it is not ASCII letters, digits and . _ + ~ -, beginning with a letter or a \
                 digit, at most 128 characters",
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
            ("interface:path:usr/bin", "it does not start with /"),
            (
                "interface:soname:lib/x.so",
                "a name holds a character its field cannot",
            ),
            ("interface:slot:pam", "a slot names no family"),
            ("interface:slot:kde:x", "no such family of plugins"),
            ("interface:feature:systemd", "a feature names no owner"),
            (
                "interface:unit:a#b",
                "it holds a character other than a letter, a digit, :, _, ., \\, - and @",
            ),
            (
                "interface:package:X",
                "it is not two or more lower-case letters, digits, +, - and ., starting with a letter or a digit",
            ),
            ("interface:path:/x/", "a component is empty, . or .."),
            (
                "interface:dbus:org.x",
                "it names neither the system bus nor the session bus",
            ),
            (
                "interface:kmod:a.b",
                "it holds a character other than a letter, a digit, _ and -",
            ),
            (
                "interface:account:a b",
                "it holds a character other than a letter, a digit, _, ., +, @ and -",
            ),
            ("interface:group:", "it is empty or longer than 255 bytes"),
            ("object:uid", "it names no namespace"),
            ("object:package:x", "no namespace of objects is so named"),
            ("object:key:/etc/x", "it is not <name>#<key>"),
            ("object:key:#k", "it is not <name>#<key>"),
            (
                "object:unit:a#b#c",
                "a directive is not <Section>.<Directive>",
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
            ("object:listen:tcp", "it names no class of socket"),
            (
                "object:listen:inet:host:sctp/1:[::]",
                "its transport is neither tcp nor udp",
            ),
            (
                "object:kmod:x#load",
                "a kernel module's aspect is not options",
            ),
            ("object:path:x", "it does not start with /"),
            ("object:aggregate:x", "it names no aggregate"),
            ("object:credential:x", "it is not <name>#<key>"),
            ("file:system", "a file names no tree"),
            ("file:boot:/x", "no such tree"),
            (
                "file:system:/lib/x",
                "a file of the system tree is not in the merged /usr's one spelling",
            ),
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

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: the composition spells a recipe in the line's own
        /// grammar, and that wider spelling opens no ambiguity -- no name
        /// or version the grammar takes holds a separator of the
        /// composition's text form (the coordinator's ruling of
        /// 2026-12-29 on the review of recipeaccounts, 1 (a)). Technique:
        /// property-based, over short texts of the grammar's characters
        /// and the separators, which the grammar often takes. Oracle: the
        /// separators themselves.
        #[test]
        fn no_name_or_version_the_line_takes_holds_a_separator(
            text in "[a-zA-Z0-9._+~:@\t\n\\\\-]{1,6}",
        ) {
            if recipe_name(&text) || recipe_version(&text) {
                prop_assert!(!text.contains(SEPARATORS), "{text:?}");
            }
        }

        /// The same, from the other side: a name or a version the grammar
        /// takes, with a separator put anywhere in it, is none. Technique:
        /// property-based, over every separator at every place. Oracle:
        /// the grammar's refusal.
        #[test]
        fn a_separator_anywhere_makes_no_name_or_version(
            name in "[a-z]([a-z0-9]|-[a-z0-9]){0,30}",
            version in "[a-zA-Z0-9][a-zA-Z0-9._+~-]{0,60}",
            separator in prop::sample::select(SEPARATORS.to_vec()),
            at in any::<prop::sample::Index>(),
        ) {
            prop_assert!(recipe_name(&name) && recipe_version(&version));
            for text in [name, version] {
                let mut cut = text.clone();
                cut.insert(at.index(text.len() + 1), separator);
                prop_assert!(!recipe_name(&cut) && !recipe_version(&cut), "{cut:?}");
            }
        }

        /// A recipe of any name and version the line takes is one node,
        /// whose text holds its one `@` between the two and reads back as
        /// itself. Technique: property-based, over the grammar. Oracle:
        /// the text cut at its separators, and the node's own reader.
        #[test]
        fn every_recipe_the_line_takes_reads_back_as_itself(
            name in "[a-z]([a-z0-9]|-[a-z0-9]){0,30}",
            version in "[a-zA-Z0-9][a-zA-Z0-9._+~-]{0,60}",
        ) {
            let node = Node::Component(Component::Local(Recipe {
                name: valid(RecipeName::read(&name)),
                version: valid(RecipeVersion::read(&version)),
            }));
            let text = node.to_string();
            let identity = format!("{name}@{version}");
            prop_assert_eq!(
                text.split(':').collect::<Vec<_>>(),
                ["component", "local", identity.as_str()]
            );
            prop_assert_eq!(text.matches('@').count(), 1);
            prop_assert_eq!(Node::read(&text), Ok(node));
        }
    }

    /// Technique: partition, Debian Policy's classes of a package's name.
    /// Oracle: `atomos-objects`' package name, which reads it as
    /// `atomos-debian` does, once: a component's package name is read by
    /// it.
    #[test]
    fn a_component_s_package_name_is_read_as_a_package_name() {
        for name in ["libc6", "g++", "0ad", "x", "Libc6", "-x", "lib.c"] {
            let text = format!("component:debian:{name}_2.41_amd64");
            assert_eq!(
                Node::read(&text).is_ok(),
                PackageName::read(name).is_ok(),
                "{text}"
            );
        }
    }
}
