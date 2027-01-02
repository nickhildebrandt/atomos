// SPDX-License-Identifier: Apache-2.0

//! The edges a tree's plugin registries draw (decision 0264, its
//! derivation `registry`; roadmap M15.63), each registry read by its one
//! reader in `atomos-plugin-registries`, where the base lays it out
//! (`atomos_recipe::BASE`'s layout):
//!
//! - a registry that names the plugins a program loads draws, from the
//!   registry's file, an edge to the slot of each plugin it names, `requires`
//!   where the program fails without it and `wants` where it goes on, its
//!   evidence the line, key or section that names it: PAM's stacks in
//!   `/etc/pam.d` and `/usr/lib/pam.d`, where Debian's libpam reads them,
//!   the name service switch, glibc's converters, EGL's vendors, Vulkan's drivers and
//!   layers, p11-kit's modules, PipeWire's and WirePlumber's configuration;
//! - each plugin it names that the tree holds -- where its loader finds it
//!   by the name, as the reader's module says -- makes the slot's member the
//!   package the plugin's file belongs to (`has-member`, its evidence the
//!   file);
//! - a registry whose program loads every entry of its kind -- EGL's
//!   vendors, Vulkan's drivers, p11-kit's modules -- makes the package of
//!   each working entry, its file read and the plugin it names held, a
//!   member of the role's slot ([`PluginRole`]), so that a need of the role
//!   names no plugin, and the entry `requires` its plugin, without which
//!   it works not;
//! - a cache that lists what a directory holds -- GIO's modules and GTK's
//!   media backends by the extension points they implement, gdk-pixbuf's
//!   loaders by the MIME types they read -- and GBM's backends, which its
//!   directory alone lists, make each package whose plugin implements a
//!   role a member of the role's slot;
//! - a directory its program looks in by a name -- gettext's catalogues,
//!   which `bindtextdomain(3)` finds by the text domain -- makes the
//!   package of each file there a member of the slot its place names
//!   (`gettext:<domain>`; roadmap M15.65), the file its evidence.
//!
//! A slot is the plugin as its registry names it -- `pam:pam_systemd.so`,
//! `nss:systemd`, `gconv:UTF-16`, `egl:libEGL_mesa.so.0`,
//! `pipewire:libpipewire-module-rt`, `spa:api.alsa.*` -- or the role --
//! `egl:vendor`, `vulkan:icd`, `p11:module`, `gbm:backend`,
//! `gio:tls-backend`, `gtk:media-backend`, `pixbuf:image/svg+xml` --, each
//! spelled where the composition's vocabulary spells it ([`PluginRole`],
//! [`Slot::gio`]); a library a manifest names by a path is its slot by the
//! path in its one spelling. A registry that names a plugin the tree lacks draws its
//! edge to a slot with no member: whether the image may ship so is the
//! composition's to decide, by the edge's strength. What a registry does
//! not say is never guessed: a registry its reader refuses, a cache that
//! lists a plugin the tree lacks or misses one it holds, a plugin or entry
//! no package owns, a name its spelling cannot carry -- each is an
//! [`Undrawn`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use atomos_composition::{Builder, Component, Derivation, Family, File, Interface, Node};
use atomos_composition::{PluginRole, Reason, Slot, Tree};
use atomos_elf::Loader;
use atomos_graph::{Relation, Strength};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_objects::{NormalPath, TreePath};
use atomos_plugin_registries::{egl, gconv, gio, nss, p11, pam, pipewire, pixbuf, vulkan};
use atomos_plugin_registries::{wireplumber, wireplumber::Kind};
use atomos_recipe::BASE;

use crate::edges::{Owner, Undrawn};

atomos_error::error! {
    /// Why a registry's reader refuses it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// Bytes that are no UTF-8 text, which every registry is.
        #[error("it is no UTF-8 text")]
        Text,
        /// glibc's cache of converters, which it reads in place of the lists
        /// where the cache is whole (`gconv_conf.c:467-473`), and which is not
        /// read here: the lists are drawn, as `iconvconfig` makes the cache of
        /// them.
        #[error("it is glibc's cache of converters, which is not read here")]
        Cache,
        /// A PAM stack.
        #[error(transparent)]
        Pam(#[from] pam::Error),
        /// The name service switch.
        #[error(transparent)]
        Nss(#[from] nss::Error),
        /// A list of glibc's converters.
        #[error(transparent)]
        Gconv(#[from] gconv::Error),
        /// An EGL vendor's manifest.
        #[error(transparent)]
        Egl(#[from] egl::Error),
        /// A Vulkan driver's manifest.
        #[error(transparent)]
        Driver(#[from] vulkan::driver::Error),
        /// A Vulkan layer's manifest.
        #[error(transparent)]
        Layer(#[from] vulkan::layer::Error),
        /// GIO's cache of modules.
        #[error(transparent)]
        Gio(#[from] gio::Error),
        /// gdk-pixbuf's cache of loaders.
        #[error(transparent)]
        Pixbuf(#[from] pixbuf::Error),
        /// A p11-kit module's configuration.
        #[error(transparent)]
        P11(#[from] p11::Error),
        /// PipeWire's configuration.
        #[error(transparent)]
        Pipewire(#[from] pipewire::Error),
        /// WirePlumber's configuration.
        #[error(transparent)]
        Wireplumber(#[from] wireplumber::Error),
    }
}

/// GTK's extension point of media backends (`gtk/gtkmediafileprivate.h`).
const MEDIA_FILE: &str = "gtk-media-file";

/// The profile WirePlumber runs by default (`src/main.c:211-212`).
const PROFILE: &str = "main";

/// The deepest directory below its module directory PipeWire looks for a
/// module in (`impl-module.c:45-83`).
const DEEPEST: usize = 8;

/// Draws the edges of every registry of `rootfs`, a tree of the
/// composition `tree`, into `builder`; what is not drawn into `undrawn`.
pub(crate) fn draw(
    rootfs: &Rootfs,
    tree: &Tree,
    owner: &dyn Fn(&str) -> Option<Owner>,
    builder: &mut Builder,
    undrawn: &mut Vec<Undrawn>,
) {
    let mut drawing = Registries {
        rootfs,
        entries: rootfs.entries(),
        tree,
        owner,
        builder,
        undrawn,
        members: BTreeSet::new(),
        unpackaged: BTreeSet::new(),
    };
    drawing.pam();
    drawing.nss();
    drawing.gconv();
    drawing.egl();
    drawing.vulkan();
    drawing.gio();
    drawing.gtk();
    drawing.gbm();
    drawing.pixbuf();
    drawing.p11();
    drawing.pipewire();
    drawing.wireplumber();
    drawing.located();
}

/// The libraries' directory of the base, in the rootfs's key form.
fn libraries() -> &'static str {
    BASE.layout.libraries.trim_start_matches('/')
}

/// The configuration's directory of the base, in the rootfs's key form.
fn configuration() -> &'static str {
    BASE.layout.configuration.trim_start_matches('/')
}

/// The data directory of the base, in the rootfs's key form.
fn data() -> String {
    format!("{}/share", BASE.layout.prefix.trim_start_matches('/'))
}

/// The directories the image's libpam, Debian's, reads stacks from, in
/// the rootfs's key form, first to last: the one fact of them, which
/// `atomos_plugin_registries::pam` keeps for each libpam, read here and by
/// the audit's rule of a session's service (`audit::pam`). The vendor's
/// directory given is the base's, `/usr/share/pam`, which Debian's libpam
/// is built without and does not read.
pub(crate) fn pam_directories() -> &'static [String] {
    static DIRECTORIES: LazyLock<Vec<String>> = LazyLock::new(|| {
        pam::directories(pam::Libpam::Debian, &format!("/{}/pam", data()))
            .into_iter()
            .map(|directory| directory.trim_start_matches('/').to_owned())
            .collect()
    });
    &DIRECTORIES
}

/// `path` in its one spelling: each `.` and empty part left out, each
/// `..` taking the part before it away, as the path reads without links.
fn lexical(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

/// The directory of the file at `key`.
fn parent(key: &str) -> &str {
    key.rsplit_once('/').map_or("", |(directory, _)| directory)
}

/// What one registry's file needs, by slot: the strongest need and the
/// first entry that says it.
type Needs = BTreeMap<Slot, (Strength, String)>;

/// A library a manifest names.
#[derive(Clone, Copy)]
struct Named<'n> {
    /// The family of the library's slot.
    family: Family,
    /// The library, as the manifest names it.
    library: &'n str,
    /// The directory a library named relative to the manifest is in.
    directory: &'n str,
    /// The manifest's member that names it.
    field: &'n str,
}

/// The registries of a tree being drawn.
struct Registries<'a> {
    rootfs: &'a Rootfs,
    entries: &'a BTreeMap<String, Entry>,
    tree: &'a Tree,
    owner: &'a dyn Fn(&str) -> Option<Owner>,
    builder: &'a mut Builder,
    undrawn: &'a mut Vec<Undrawn>,
    /// Each member drawn, once.
    members: BTreeSet<(Slot, Component)>,
    /// Each plugin said to belong to no package, once.
    unpackaged: BTreeSet<String>,
}

impl<'a> Registries<'a> {
    /// The files directly in `directory`, by their keys, in order.
    fn children(&self, directory: &str) -> Vec<String> {
        let prefix = format!("{directory}/");
        self.entries
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| key)
            .filter(|key| !key[prefix.len()..].contains('/'))
            .filter(|key| self.contents(key).is_some())
            .cloned()
            .collect()
    }

    /// The file at `key`, every link on the way followed by the one walk
    /// ([`crate::deliver::file`]): where it really is, and its bytes. None
    /// where the tree holds no file there, or its links go round.
    fn followed(&self, key: &str) -> Option<(String, &'a [u8])> {
        crate::deliver::file(self.rootfs, &format!("/{key}"))
            .ok()
            .flatten()
            .map(|(resolved, bytes)| (resolved.key, bytes))
    }

    /// The bytes of the file at `key`, followed through its links.
    fn contents(&self, key: &str) -> Option<&'a [u8]> {
        self.followed(key).map(|(_, bytes)| bytes)
    }

    /// Where the file at `key` really is, every link followed; none where
    /// the tree holds no file there.
    fn real(&self, key: &str) -> Option<String> {
        self.followed(key).map(|(real, _)| real)
    }

    /// The text of the registry at `key`; none, said, where it is no text.
    fn text(&mut self, key: &str) -> Option<&'a str> {
        let bytes = self.contents(key)?;
        if let Ok(text) = std::str::from_utf8(bytes) {
            Some(text)
        } else {
            self.undrawn.push(Undrawn::Registry {
                path: format!("/{key}"),
                why: Refused::Text,
            });
            None
        }
    }

    /// Says that the reader refused the registry at `key`.
    fn refused(&mut self, key: &str, why: impl Into<Refused>) {
        self.undrawn.push(Undrawn::Registry {
            path: format!("/{key}"),
            why: why.into(),
        });
    }

    /// The registry at `key` read by `read`; none, said, where it is no
    /// text or its reader refuses it.
    fn read_text<T, E: Into<Refused>>(
        &mut self,
        key: &str,
        read: impl FnOnce(&'a str) -> Result<T, E>,
    ) -> Option<T> {
        let text = self.text(key)?;
        read(text).map_err(|why| self.refused(key, why)).ok()
    }

    /// The slot of `family` of the plugin the registry at `registry`
    /// names `key`, where its spelling can carry the key and it is no
    /// role's, whose slot the plugin's would be mistaken for; else none,
    /// said.
    fn slot(&mut self, registry: &str, family: Family, key: &str) -> Option<Slot> {
        let slot = Slot {
            family,
            key: key.to_owned(),
        };
        if PluginRole::EVERY
            .into_iter()
            .any(|role| role.slot() == slot)
        {
            self.undrawn.push(Undrawn::Unkeyed {
                path: format!("/{registry}"),
                named: key.to_owned(),
            });
            return None;
        }
        self.spelled(registry, key, slot)
    }

    /// `slot`, the slot of what the registry at `registry` names `named`,
    /// where its spelling can carry its key; else none, said.
    fn spelled(&mut self, registry: &str, named: &str, slot: Slot) -> Option<Slot> {
        if slot.key.is_empty() || slot.key.chars().any(char::is_control) {
            self.undrawn.push(Undrawn::Unkeyed {
                path: format!("/{registry}"),
                named: named.to_owned(),
            });
            return None;
        }
        Some(slot)
    }

    /// A need of the registry's file at `registry` of `slot`, kept with the
    /// others of the file in `needs`, the strongest of two with its own
    /// evidence: a hard need after a soft one is said by its own line.
    fn need(needs: &mut Needs, slot: Slot, strength: Strength, evidence: String) {
        let entry = needs.entry(slot).or_insert((strength, evidence.clone()));
        if strength == Strength::Hard && entry.0 != Strength::Hard {
            *entry = (Strength::Hard, evidence);
        }
    }

    /// The edges of the registry's file at `registry` to every slot it
    /// needs.
    fn needs(&mut self, registry: &str, needs: Needs) {
        let Ok(path) = TreePath::read(&format!("/{registry}")) else {
            return;
        };
        let file = Node::File(File {
            tree: self.tree.clone(),
            path,
        });
        for (slot, (strength, evidence)) in needs {
            let to = Node::Interface(Interface::Slot(slot));
            self.builder.node(file.clone()).node(to.clone()).edge(
                file.clone(),
                Relation::Requires(strength),
                to,
                Reason {
                    derivation: Derivation::Registry,
                    evidence,
                },
            );
        }
    }

    /// The package of the file at `file` -- a plugin, or the entry that
    /// makes its package a role's member --, the member of `slot` where the
    /// tree holds the file, the file where it really is the evidence; a
    /// file no package owns said. Whether the tree holds the file.
    fn member(&mut self, slot: &Slot, file: &str) -> bool {
        let Some(real) = self.real(file) else {
            return false;
        };
        let Some(component @ (Component::Debian(_) | Component::Local(_))) =
            (self.owner)(&format!("/{real}")).map(|owner| owner.component)
        else {
            if self.unpackaged.insert(real.clone()) {
                self.undrawn.push(Undrawn::Unpackaged {
                    file: format!("/{real}"),
                });
            }
            return true;
        };
        if !self.members.insert((slot.clone(), component.clone())) {
            return true;
        }
        let group = Node::Interface(Interface::Slot(slot.clone()));
        let member = Node::Component(component);
        self.builder.node(group.clone()).node(member.clone()).edge(
            group,
            Relation::HasMember,
            member,
            Reason {
                derivation: Derivation::Registry,
                evidence: format!("/{real}"),
            },
        );
        true
    }

    /// A library as its loader finds the name: by its path where it is
    /// absolute; relative to `directory`, the manifest's that names it,
    /// where it holds a `/` -- none where nothing is it relative to, as
    /// `dlopen` takes it from the process's working directory --; else in
    /// the loader's directories, where one holds it.
    fn library(&self, name: &str, directory: Option<&str>) -> Option<String> {
        if let Some(path) = name.strip_prefix('/') {
            return Some(path.to_owned());
        }
        if name.contains('/') {
            return directory.map(|directory| format!("{directory}/{name}"));
        }
        Loader::trusted()
            .directories
            .iter()
            .map(|directory| format!("{}/{name}", directory.trim_start_matches('/')))
            .find(|candidate| self.real(candidate).is_some())
    }

    /// PAM's stacks: every module each rule names, `requires` where its
    /// control does not ignore its absence (`pam.rs`). A stack in
    /// `/etc/pam.d` hides one of its name further down PAM's search. The
    /// stacks are the image's packages', read as the libpam the image ships
    /// reads them: Debian's, which reads Debian's `@include` besides.
    fn pam(&mut self) {
        let modules = format!("{}/security", libraries());
        let mut seen = BTreeSet::new();
        for directory in pam_directories() {
            for key in self.children(directory) {
                let name = key.rsplit('/').next().unwrap_or_default().to_owned();
                if !seen.insert(name) {
                    continue;
                }
                let Some(stack) = self.read_text(&key, |text| pam::read(text, pam::Libpam::Debian))
                else {
                    continue;
                };
                let mut needs = Needs::new();
                for rule in &stack.rules {
                    let Some(module) = rule.module() else {
                        continue;
                    };
                    let Some(slot) = self.slot(&key, Family::Pam, module) else {
                        continue;
                    };
                    let plugin = match module.strip_prefix('/') {
                        Some(path) => path.to_owned(),
                        None => format!("{modules}/{module}"),
                    };
                    self.member(&slot, &plugin);
                    let strength = if rule.absence_borne() {
                        Strength::Soft
                    } else {
                        Strength::Hard
                    };
                    Self::need(&mut needs, slot, strength, format!("line {}", rule.line));
                }
                self.needs(&key, needs);
            }
        }
    }

    /// The name service switch: every service's module, `requires` where
    /// its criteria return on `UNAVAIL`.
    fn nss(&mut self) {
        let key = format!("{}/nsswitch.conf", configuration());
        let Some(switch) = self.read_text(&key, nss::read) else {
            return;
        };
        let mut needs = Needs::new();
        for database in &switch.databases {
            for service in &database.services {
                // A service in the C library has no module; the reader
                // spells every other's name as a slot's key can be.
                let Some((module, slot)) = service.module().and_then(|module| {
                    Some((module, self.slot(&key, Family::Nss, &service.name)?))
                }) else {
                    continue;
                };
                if let Some(plugin) = self.library(&module, None) {
                    self.member(&slot, &plugin);
                }
                let strength = if service.absence_borne() {
                    Strength::Soft
                } else {
                    Strength::Hard
                };
                let evidence = format!("line {}: {}", database.line, database.name);
                Self::need(&mut needs, slot, strength, evidence);
            }
        }
        self.needs(&key, needs);
    }

    /// glibc's converters: every module of `gconv-modules` and of
    /// `gconv-modules.d/*.conf`, each wanted, as a conversion fails alone
    /// without it. The lists share one table of aliases and one of modules
    /// (`gconv_conf.c:126-129`, `:207-225`), which keeps one module for each
    /// conversion: a list whose alias another's module converts from or
    /// another names, whose module converts from another's alias, or whose
    /// conversion another converts, is refused as one list's would be. A
    /// cache beside them, which glibc reads in their place, is said.
    fn gconv(&mut self) {
        let directory = format!("{}/gconv", libraries());
        let mut lists = vec![format!("{directory}/gconv-modules")];
        lists.extend(
            self.children(&format!("{directory}/gconv-modules.d"))
                .into_iter()
                .filter(|key| {
                    let name = key.rsplit('/').next().unwrap_or_default();
                    name.len() > 5 && name.as_bytes().ends_with(b".conf")
                }),
        );
        let cache = format!("{directory}/gconv-modules.cache");
        if self.contents(&cache).is_some() {
            self.refused(&cache, Refused::Cache);
        }
        let mut aliases = BTreeSet::new();
        let mut froms = BTreeSet::new();
        let mut conversions = BTreeSet::new();
        for key in lists {
            let Some(modules) = self.read_text(&key, gconv::read) else {
                continue;
            };
            // The first line, in the list's order, that clashes with a list
            // read before.
            let of_aliases = modules.aliases.iter().find_map(|alias| {
                let name = alias.name.clone();
                if froms.contains(&alias.name) {
                    Some((alias.line, gconv::Refusal::AliasOfModule(name)))
                } else {
                    aliases
                        .contains(&alias.name)
                        .then_some((alias.line, gconv::Refusal::Twice(name)))
                }
            });
            let of_modules = modules.modules.iter().find_map(|module| {
                let (from, to) = (module.from.clone(), module.to.clone());
                if aliases.contains(&module.from) {
                    Some((module.line, gconv::Refusal::ModuleOfAlias(from)))
                } else {
                    conversions
                        .contains(&(from.clone(), to.clone()))
                        .then_some((module.line, gconv::Refusal::Conversion { from, to }))
                }
            });
            let clash = match (of_aliases, of_modules) {
                (Some(alias), Some(module)) => {
                    Some(if alias.0 < module.0 { alias } else { module })
                }
                (alias, module) => alias.or(module),
            };
            if let Some((line, why)) = clash {
                self.refused(&key, gconv::Error { line, why });
                continue;
            }
            aliases.extend(modules.aliases.iter().map(|alias| alias.name.clone()));
            froms.extend(modules.modules.iter().map(|module| module.from.clone()));
            conversions.extend(
                modules
                    .modules
                    .iter()
                    .map(|module| (module.from.clone(), module.to.clone())),
            );
            let mut needs = Needs::new();
            for module in &modules.modules {
                let Some(slot) = self.slot(&key, Family::Gconv, &module.name) else {
                    continue;
                };
                let file = module.file();
                let plugin = match file.strip_prefix('/') {
                    Some(path) => path.to_owned(),
                    None => format!("{directory}/{file}"),
                };
                self.member(&slot, &plugin);
                let evidence = format!("line {}", module.line);
                Self::need(&mut needs, slot, Strength::Soft, evidence);
            }
            self.needs(&key, needs);
        }
    }

    /// The manifests of `directories` whose names end in `.json`, in
    /// order.
    /// Each with where it really is, every link followed.
    fn manifests(&self, directories: &[String]) -> Vec<(String, String, &'a [u8])> {
        directories
            .iter()
            .flat_map(|directory| self.children(directory))
            .filter(|key| key.as_bytes().ends_with(b".json"))
            .filter_map(|key| self.followed(&key).map(|(real, bytes)| (key, real, bytes)))
            .collect()
    }

    /// A manifest's library, named by its member `field`, its slot keyed
    /// by the name where it is bare and by the path it names, in its one
    /// spelling, where it names one, `field` and the name as written the
    /// evidence; its package the library's slot's member. Where the tree
    /// holds the library and the manifest plays `role`, the manifest's
    /// package is a member of the role's slot and the manifest `requires`
    /// the library -- a member's entry works only with it (the
    /// coordinator's ruling: a role's members are the packages with a
    /// working manifest) --; else the manifest `wants` it, its loader going
    /// on without it.
    fn manifest(&mut self, key: &str, named: Named<'_>, role: Option<PluginRole>) {
        let plugin = self.library(named.library, Some(named.directory));
        let spelling = match &plugin {
            Some(path) if named.library.contains('/') => format!("/{}", lexical(path)),
            _ => named.library.to_owned(),
        };
        let Some(slot) = self.slot(key, named.family, &spelling) else {
            return;
        };
        let held = plugin.is_some_and(|plugin| self.member(&slot, &plugin));
        let strength = match role {
            Some(role) if held => {
                self.member(&role.slot(), key);
                Strength::Hard
            }
            _ => Strength::Soft,
        };
        let mut needs = Needs::new();
        let evidence = format!("{}: {}", named.field, named.library);
        Self::need(&mut needs, slot, strength, evidence);
        self.needs(key, needs);
    }

    /// EGL's vendors: glvnd's manifests in `/etc` and `/usr/share`, each a
    /// vendor, a library named relative to it in its directory after every
    /// link is followed (`egl.rs`).
    fn egl(&mut self) {
        let directories = [
            format!("{}/glvnd/egl_vendor.d", configuration()),
            format!("{}/glvnd/egl_vendor.d", data()),
        ];
        for (key, real, bytes) in self.manifests(&directories) {
            match egl::read(bytes) {
                Ok(vendor) => {
                    let named = Named {
                        family: Family::Egl,
                        library: &vendor.library,
                        directory: parent(&real),
                        field: "ICD.library_path",
                    };
                    self.manifest(&key, named, Some(PluginRole::EglVendor));
                }
                Err(why) => self.refused(&key, why),
            }
        }
    }

    /// Vulkan's drivers and layers: the loader's manifests in `/etc` and
    /// `/usr/share`, each driver one, a library named relative to its
    /// manifest in the directory it was found in (`vulkan/mod.rs`).
    fn vulkan(&mut self) {
        let roots = [configuration().to_owned(), data()];
        let within = |name: &str| {
            roots
                .iter()
                .map(|root| format!("{root}/vulkan/{name}"))
                .collect::<Vec<_>>()
        };
        for (key, _, bytes) in self.manifests(&within("icd.d")) {
            match vulkan::driver::read(bytes) {
                Ok(driver) => {
                    let named = Named {
                        family: Family::Vulkan,
                        library: &driver.library,
                        directory: parent(&key),
                        field: "ICD.library_path",
                    };
                    self.manifest(&key, named, Some(PluginRole::VulkanDriver));
                }
                Err(why) => self.refused(&key, why),
            }
        }
        for (name, directory) in [
            ("implicit_layer.d", vulkan::layer::Directory::Implicit),
            ("explicit_layer.d", vulkan::layer::Directory::Explicit),
        ] {
            for (key, _, bytes) in self.manifests(&within(name)) {
                match vulkan::layer::read(bytes, directory) {
                    Ok(layers) => {
                        for layer in layers {
                            let field = format!("{}: library_path", layer.name);
                            let named = Named {
                                family: Family::Vulkan,
                                library: &layer.library,
                                directory: parent(&key),
                                field: &field,
                            };
                            self.manifest(&key, named, None);
                        }
                    }
                    Err(why) => self.refused(&key, why),
                }
            }
        }
    }

    /// A cache's plugins against its directory's: each one it lists the
    /// tree lacks, and each the directory holds it does not list, said.
    fn drift(&mut self, cache: &str, listed: &BTreeSet<String>, held: Vec<String>) {
        for plugin in listed {
            if self.real(plugin).is_none() {
                self.undrawn.push(Undrawn::Unfilled {
                    registry: format!("/{cache}"),
                    plugin: format!("/{plugin}"),
                });
            }
        }
        for plugin in held {
            if !listed.contains(&plugin) {
                self.undrawn.push(Undrawn::Unlisted {
                    registry: format!("/{cache}"),
                    plugin: format!("/{plugin}"),
                });
            }
        }
    }

    /// The modules of a directory GIO scans, by its `giomodule.cache`: each
    /// package a member of the slot of every extension point its module
    /// implements (`slot`), and an extension point that has no slot there
    /// said.
    fn modules(&mut self, directory: &str, slot: impl Fn(&str) -> Option<Slot>) {
        let cache = format!("{directory}/giomodule.cache");
        let held: Vec<String> = self
            .children(directory)
            .into_iter()
            .filter(|key| gio::a_module(key.rsplit('/').next().unwrap_or_default()))
            .collect();
        let mut listed = BTreeSet::new();
        if self.contents(&cache).is_some() {
            let Some(modules) = self.read_text(&cache, gio::read) else {
                return;
            };
            for module in modules {
                let plugin = format!("{directory}/{}", module.file);
                let mut slots = Vec::new();
                for point in &module.extension_points {
                    let Some(candidate) = slot(point) else {
                        self.undrawn.push(Undrawn::Unloaded {
                            registry: format!("/{cache}"),
                            point: point.clone(),
                        });
                        continue;
                    };
                    slots.extend(self.spelled(&cache, point, candidate));
                }
                for slot in slots {
                    self.member(&slot, &plugin);
                }
                listed.insert(plugin);
            }
        }
        self.drift(&cache, &listed, held);
    }

    /// GIO's modules: `giomodule.cache`'s, each package a member of the
    /// slot of every extension point its module implements.
    fn gio(&mut self) {
        self.modules(&format!("{}/gio/modules", libraries()), |point| {
            Some(Slot::gio(point))
        });
    }

    /// GTK's media backends: the `giomodule.cache` of GTK 4's media
    /// directory, which GTK scans for its extension point `gtk-media-file`
    /// (`gtk/gtkmediafile.c`), each package of a module that implements it
    /// a member of the role's slot. Another extension point a module there
    /// implements is met only in GTK's own processes, after its scan, and
    /// is said: no slot holds it.
    fn gtk(&mut self) {
        self.modules(&format!("{}/gtk-4.0/4.0.0/media", libraries()), |point| {
            (point == MEDIA_FILE).then(|| PluginRole::GtkMediaBackend.slot())
        });
    }

    /// GBM's backends: each `<name>_gbm.so` of libgbm's directory of
    /// backends, which it loads by the name (Mesa's `src/gbm/main/backend.c`),
    /// its package a member of the role's slot.
    fn gbm(&mut self) {
        let slot = PluginRole::GbmBackend.slot();
        for key in self.children(&format!("{}/gbm", libraries())) {
            if key.as_bytes().ends_with(b"_gbm.so") {
                self.member(&slot, &key);
            }
        }
    }

    /// gdk-pixbuf's loaders: `loaders.cache`'s, each package a member of
    /// the slot of every MIME type its loader reads.
    fn pixbuf(&mut self) {
        let directory = format!("{}/gdk-pixbuf-2.0/2.10.0", libraries());
        let cache = format!("{directory}/loaders.cache");
        let held: Vec<String> = self
            .children(&format!("{directory}/loaders"))
            .into_iter()
            .filter(|key| key.as_bytes().ends_with(b".so"))
            .collect();
        let mut listed = BTreeSet::new();
        if self.contents(&cache).is_some() {
            let Some(loaders) = self.read_text(&cache, pixbuf::read) else {
                return;
            };
            for loader in loaders {
                let Some(plugin) = loader.module.strip_prefix('/').map(str::to_owned) else {
                    self.undrawn.push(Undrawn::Unspelled {
                        path: format!("/{cache}"),
                        named: loader.module.clone(),
                    });
                    continue;
                };
                for mime in &loader.mime_types {
                    if let Some(slot) = self.slot(&cache, Family::Pixbuf, mime) {
                        self.member(&slot, &plugin);
                    }
                }
                listed.insert(plugin);
            }
        }
        self.drift(&cache, &listed, held);
    }

    /// gettext's catalogues: each file whose place alone fills a slot
    /// ([`crate::needs::located`]), its package a member; the locale
    /// directory is the registry gettext looks in by name. A link there
    /// counts where it leads to a file, which `bindtextdomain(3)` opens
    /// through it, its member the file's package as for every plugin laid
    /// by a link -- the one rule of [`crate::needs::listed`], which counts a
    /// recipe's link as its file. Only the entries below the locale
    /// directory are read.
    fn located(&mut self) {
        let entries = self.entries;
        let locale = format!("{}/locale/", data());
        for (key, entry) in entries
            .range(locale.clone()..)
            .take_while(|(key, _)| key.starts_with(&locale))
        {
            if matches!(entry.content, Content::Directory) {
                continue;
            }
            let leads_to_a_file = self.real(key).is_some_and(|real| {
                matches!(
                    entries.get(&real).map(|real| &real.content),
                    Some(Content::File(_))
                )
            });
            let Some(slot) = leads_to_a_file
                .then(|| NormalPath::read(&format!("/{key}")).ok())
                .flatten()
                .as_ref()
                .and_then(crate::needs::located)
            else {
                continue;
            };
            self.member(&slot, key);
        }
    }

    /// p11-kit's modules: each `.module` file's library, `requires` where
    /// it is critical; where the tree holds the library, the file's package
    /// a member of `p11:module` -- p11-kit loads each module a program's
    /// `enable-in` and `disable-in` do not leave out -- and the library
    /// `requires`d, as a member's entry works only with it. One of a name
    /// in both directories, whose keys p11-kit merges, and one whose file's
    /// name p11-kit warns of, said.
    fn p11(&mut self) {
        let directories = [
            format!("{}/pkcs11/modules", configuration()),
            format!("{}/p11-kit/modules", data()),
        ];
        let modules = format!("{}/pkcs11", libraries());
        let mut seen = BTreeSet::new();
        for directory in &directories {
            for key in self.children(directory) {
                let file = key.rsplit('/').next().unwrap_or_default().to_owned();
                let Some(name) = p11::name(&file).map(str::to_owned) else {
                    self.undrawn.push(Undrawn::Misnamed {
                        path: format!("/{key}"),
                    });
                    continue;
                };
                if !seen.insert(name) {
                    self.undrawn.push(Undrawn::Merged {
                        path: format!("/{key}"),
                    });
                    continue;
                }
                let Some(module) = self.read_text(&key, p11::read) else {
                    continue;
                };
                let Some(library) = &module.library else {
                    continue;
                };
                let Some(slot) = self.slot(&key, Family::P11, library) else {
                    continue;
                };
                let plugin = match library.strip_prefix('/') {
                    Some(path) => path.to_owned(),
                    None => format!("{modules}/{library}"),
                };
                let held = self.member(&slot, &plugin);
                if held {
                    self.member(&PluginRole::P11Module.slot(), &key);
                }
                let strength = if module.absence_borne() && !held {
                    Strength::Soft
                } else {
                    Strength::Hard
                };
                let mut needs = Needs::new();
                Self::need(&mut needs, slot, strength, format!("module: {library}"));
                self.needs(&key, needs);
            }
        }
    }

    /// The file of PipeWire's module `name`, a file and no directory:
    /// `<name>.so` in its module directory, or in a directory below it,
    /// eight deep, its name whole -- `sub/i` is `sub/i.so` there
    /// (`find_module`, `impl-module.c:36-83`). Of two below, the first by
    /// name; PipeWire takes the first its directory lists.
    fn pipewire_module_file(&self, name: &str) -> Option<String> {
        let directory = format!("{}/pipewire-0.3", libraries());
        let direct = format!("{directory}/{name}.so");
        if self.contents(&direct).is_some() {
            return Some(direct);
        }
        let file = format!("/{name}.so");
        let prefix = format!("{directory}/");
        self.entries
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| key)
            .filter(|key| {
                key.strip_suffix(&file).is_some_and(|below| {
                    below.len() >= directory.len()
                        && below[directory.len()..].matches('/').count() <= DEEPEST
                })
            })
            .find(|key| self.contents(key).is_some())
            .cloned()
    }

    /// The needs of PipeWire's sections in one file, each said by its
    /// section and the name it holds, after `within` where the sections
    /// are a component's: each
    /// SPA library by its factories, wanted; each module, `requires` where
    /// its absence is not borne.
    fn pipewire_needs(
        &mut self,
        key: &str,
        within: &str,
        (libraries, modules): (&[pipewire::Library], &[pipewire::Module]),
        needs: &mut Needs,
    ) {
        let spa = format!("{}/spa-0.2", self::libraries());
        for library in libraries {
            let Some(slot) = self.slot(key, Family::Spa, &library.factories) else {
                continue;
            };
            self.member(&slot, &format!("{spa}/{}", library.file()));
            let evidence = format!("{within}context.spa-libs: {}", library.name);
            Self::need(needs, slot, Strength::Soft, evidence);
        }
        for module in modules {
            self.pipewire_module(
                key,
                &module.name,
                module.absence_borne,
                &format!("{within}context.modules: {}", module.name),
                needs,
            );
        }
    }

    /// The need of PipeWire's module `name`, said by `evidence`:
    /// `requires` where its absence is not borne; its package the slot's
    /// member where the tree holds it.
    fn pipewire_module(
        &mut self,
        key: &str,
        name: &str,
        absence_borne: bool,
        evidence: &str,
        needs: &mut Needs,
    ) {
        let Some(slot) = self.slot(key, Family::Pipewire, name) else {
            return;
        };
        if let Some(plugin) = self.pipewire_module_file(name) {
            self.member(&slot, &plugin);
        }
        let strength = if absence_borne {
            Strength::Soft
        } else {
            Strength::Hard
        };
        Self::need(needs, slot, strength, evidence.to_owned());
    }

    /// PipeWire's configuration: every `*.conf` of `/usr/share/pipewire`
    /// that `/etc/pipewire` does not hide, read with its drop-ins of either
    /// directory -- `/usr/share`'s before `/etc`'s, each in the order of
    /// their names, as PipeWire loads them (`conf.c:476-535`) -- whose
    /// `context.properties` decide every condition of them all.
    fn pipewire(&mut self) {
        let directories = [
            format!("{}/pipewire", configuration()),
            format!("{}/pipewire", data()),
        ];
        let mut seen = BTreeSet::new();
        let mut files = Vec::new();
        for directory in &directories {
            for key in self.children(directory) {
                let name = key.rsplit('/').next().unwrap_or_default().to_owned();
                if name.as_bytes().ends_with(b".conf") && seen.insert(name.clone()) {
                    files.push((key, name));
                }
            }
        }
        for (key, name) in files {
            let mut keys = vec![key];
            for directory in directories.iter().rev() {
                keys.extend(
                    self.children(&format!("{directory}/{name}.d"))
                        .into_iter()
                        .filter(|key| key.as_bytes().ends_with(b".conf")),
                );
            }
            let read: Vec<(String, &'a [u8])> = keys
                .into_iter()
                .filter_map(|key| self.contents(&key).map(|bytes| (key, bytes)))
                .collect();
            let texts: Vec<&[u8]> = read.iter().map(|(_, bytes)| *bytes).collect();
            let configurations = pipewire::read_with_drop_ins(&texts);
            for ((key, _), configuration) in read.iter().zip(configurations) {
                let configuration = match configuration {
                    Ok(configuration) => configuration,
                    Err(why) => {
                        self.refused(key, why);
                        continue;
                    }
                };
                let mut needs = Needs::new();
                let sections = (&configuration.libraries[..], &configuration.modules[..]);
                self.pipewire_needs(key, "", sections, &mut needs);
                self.needs(key, needs);
            }
        }
    }

    /// WirePlumber's configuration under its own profile: its modules, the
    /// modules of PipeWire's it loads, and the SPA libraries it maps. A
    /// fragment in `wireplumber.conf.d`, which merges into the sections
    /// and is not read here, said.
    fn wireplumber(&mut self) {
        let directories = [
            format!("{}/wireplumber", configuration()),
            format!("{}/wireplumber", data()),
        ];
        for directory in &directories {
            for key in self.children(&format!("{directory}/wireplumber.conf.d")) {
                self.undrawn.push(Undrawn::Fragment {
                    path: format!("/{key}"),
                });
            }
        }
        let Some((key, bytes)) = directories
            .iter()
            .map(|directory| format!("{directory}/wireplumber.conf"))
            .find_map(|key| self.contents(&key).map(|bytes| (key, bytes)))
        else {
            return;
        };
        let configuration = match wireplumber::read(bytes, PROFILE) {
            Ok(configuration) => configuration,
            Err(why) => return self.refused(&key, why),
        };
        let mut needs = Needs::new();
        let sections = (&configuration.libraries[..], &configuration.modules[..]);
        self.pipewire_needs(&key, "", sections, &mut needs);
        let modules = format!("{}/wireplumber-0.5", libraries());
        for component in &configuration.components {
            let strength = if component.required {
                Strength::Hard
            } else {
                Strength::Soft
            };
            let name = match &component.kind {
                Kind::Module(name) | Kind::PipewireModule(name) | Kind::Script(name) => {
                    name.as_str()
                }
                Kind::Virtual => "virtual",
            };
            let label = component.provides.as_deref().unwrap_or(name);
            let evidence = format!("wireplumber.components: {label}");
            match &component.kind {
                Kind::Module(file) => {
                    if let Some(slot) = self.slot(&key, Family::Wireplumber, file) {
                        self.member(&slot, &format!("{modules}/{file}"));
                        Self::need(&mut needs, slot, strength, evidence.clone());
                    }
                }
                Kind::PipewireModule(name) => {
                    self.pipewire_module(&key, name, !component.required, &evidence, &mut needs);
                }
                Kind::Script(_) | Kind::Virtual => {}
            }
            let sections = (&component.libraries[..], &component.modules[..]);
            self.pipewire_needs(&key, &format!("{evidence}: "), sections, &mut needs);
        }
        self.needs(&key, needs);
    }
}

#[cfg(test)]
mod tests {
    use atomos_composition::{Builder, Component, Composition, Derivation, File, Node, Package};
    use atomos_composition::{Reason, Tree};
    use atomos_graph::{Direction, Relation, Strength};
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_objects::TreePath;
    use atomos_testkit::elf::Builder as Object;

    use super::lexical;
    use crate::edges::{Owner, Undrawn, draw};

    /// The package of Debian's named `name`.
    fn package(name: &str) -> Component {
        Component::Debian(Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
        })
    }

    /// The packages of the tree's files, by the start of their paths.
    const OWNERS: [(&str, &str); 21] = [
        ("/usr/lib/security/pam_local.so", ""),
        ("/usr/lib/security/", "libpam-modules"),
        ("/usr/lib/libnss_", "systemd"),
        ("/usr/lib/gconv/", "libc6"),
        ("/usr/share/glvnd/egl_vendor.d/70_gone", "gone-egl"),
        ("/usr/share/glvnd/", "libegl-mesa0"),
        ("/usr/share/vulkan/icd.d/", "mesa-vulkan-drivers"),
        ("/usr/share/p11-kit/modules/", "p11-kit-modules"),
        ("/usr/lib/gtk-4.0/", "gtk-media"),
        ("/usr/lib/gbm/", "libgbm"),
        ("/opt/vendor/", "vendor"),
        ("/usr/lib/libEGL_mesa", "mesa"),
        ("/usr/lib/libvulkan", "mesa"),
        ("/usr/lib/libVkLayer", "mesa"),
        ("/usr/lib/gio/", "glib-networking"),
        ("/usr/lib/gdk-pixbuf-2.0/", "gdk-pixbuf"),
        ("/usr/lib/pkcs11/", "p11-kit"),
        ("/usr/lib/pipewire-0.3/", "pipewire"),
        ("/usr/lib/spa-0.2/", "pipewire"),
        ("/usr/lib/wireplumber-0.5/", "wireplumber"),
        ("/", "base"),
    ];

    /// What the file at `path` belongs to: its package, of a project of
    /// the package's name; none for one no package holds.
    fn owner(path: &str) -> Option<Owner> {
        OWNERS
            .iter()
            .find(|(start, _)| path.starts_with(start))
            .and_then(|(_, name)| {
                (!name.is_empty()).then(|| Owner {
                    component: package(name),
                    project: (*name).to_owned(),
                })
            })
    }

    /// The package of the file at `path`; none for one no package holds.
    fn package_of(path: &str) -> Option<Component> {
        owner(path).map(|owner| owner.component)
    }

    /// A tree of the base's layout with one registry of every family, the
    /// plugins they name where it holds them, and what draws nothing.
    fn tree() -> Rootfs {
        let mut tctildr = Object::new();
        tctildr
            .named(14, "libtss2-tctildr.so.0")
            .named(1, "libc.so.6");
        let mut rootfs = Rootfs::new();
        for (path, contents) in [
            (
                "/etc/pam.d/login",
                &b"auth required pam_unix.so\n-session optional pam_systemd.so\nsession required pam_gone.so\naccount include other\n@include other\n"[..],
            ),
            (
                "/etc/pam.d/other",
                b"auth optional pam_local.so\nauth required pam_local.so\n",
            ),
            ("/usr/lib/pam.d/login", b"auth required pam_hidden.so\n"),
            ("/usr/lib/pam.d/broken", b"acount required pam_unix.so\n"),
            (
                "/usr/share/pam/pam.d/vendored",
                b"auth required pam_vendored.so\n",
            ),
            ("/usr/lib/security/pam_unix.so", b"plugin"),
            ("/usr/lib/security/pam_systemd.so", b"plugin"),
            ("/usr/lib/security/pam_hidden.so", b"plugin"),
            ("/usr/lib/security/pam_local.so", b"plugin"),
            (
                "/etc/nsswitch.conf",
                b"passwd: files systemd\nhosts: files dns\ngroup: sss [UNAVAIL=return] files\n",
            ),
            ("/usr/lib/libnss_systemd.so.2", b"plugin"),
            (
                "/usr/lib/gconv/gconv-modules",
                b"module UTF-16// INTERNAL UTF-16 1\nmodule INTERNAL UTF-16// UTF-16 1\n",
            ),
            ("/usr/lib/gconv/UTF-16.so", b"plugin"),
            (
                "/usr/lib/gconv/gconv-modules.d/clash.conf",
                b"alias UTF-16// UCS-2//\n",
            ),
            ("/usr/lib/gconv/gconv-modules.cache", b"cache"),
            (
                "/usr/lib/gio/modules/giomodule.cache",
                b"libgiognutls.so: gio-tls-backend\nlibgone.so: gio-vfs\n",
            ),
            ("/usr/lib/gio/modules/libgiognutls.so", b"plugin"),
            ("/usr/lib/gio/modules/libextra.so", b"plugin"),
            (
                "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
                b"\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-png.so\"\n\
                  \"png\" 5 \"gdk-pixbuf\" \"PNG\" \"LGPL\"\n\
                  \"image/png\" \"\"\n\
                  \"png\" \"\"\n\
                  \"\\211PNG\\r\\n\\032\\n\" \"\" 100 \n\n",
            ),
            ("/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-png.so", b"plugin"),
            ("/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-x.so", b"plugin"),
            (
                "/etc/pkcs11/modules/opensc.module",
                b"module: /usr/lib/opensc-pkcs11.so\ncritical: yes\n",
            ),
            ("/usr/share/p11-kit/modules/p11-kit-trust.module", b"module: p11-kit-trust.so\n"),
            ("/usr/share/p11-kit/modules/README", b"module: x.so\n"),
            ("/usr/lib/pkcs11/p11-kit-trust.so", b"plugin"),
            ("/usr/lib/libtss2-tctildr.so.0", &tctildr.bytes()),
        ] {
            rootfs.write(path, contents, 0o644).expect("written");
        }
        for (path, contents) in pipewire_files().into_iter().chain(manifest_files()) {
            rootfs.write(path, contents, 0o644).expect("written");
        }
        // A vendor's manifest laid by a link, whose library glvnd finds
        // beside the file the link leads to.
        rootfs
            .link(
                "/usr/share/glvnd/egl_vendor.d/60_vendor.json",
                "/opt/vendor/egl/vendor.json",
            )
            .expect("linked");
        rootfs
            .link(
                "/usr/share/vulkan/icd.d/linked_icd.json",
                "/opt/vendor/vulkan/icd.json",
            )
            .expect("linked");
        rootfs
    }

    /// A layer of Mesa's, its library by its name.
    const LAYER: &str = r#"{"file_format_version": "1.2.1", "layer": {"name": "VK_LAYER_MESA_device_select", "type": "GLOBAL", "library_path": "libVkLayer_MESA_device_select.so", "api_version": "1.4.303", "implementation_version": "1", "description": "d", "disable_environment": {"NODEVICE_SELECT": "1"}}}"#;
    /// A layer whose library is named relative to its manifest's
    /// directory, as the loader joins the two.
    const EXPLICIT: &str = r#"{"file_format_version": "1.2.1", "layer": {"name": "VK_LAYER_relative", "type": "GLOBAL", "library_path": "../../../lib/libVkLayer_relative.so", "api_version": "1.4.303", "implementation_version": "1", "description": "d"}}"#;

    /// The files of `tree()` of the roles: EGL's vendors and Vulkan's
    /// drivers and layers with the libraries they name, GTK's media
    /// backends and GBM's.
    fn manifest_files() -> Vec<(&'static str, &'static [u8])> {
        vec![
            (
                "/usr/share/glvnd/egl_vendor.d/50_mesa.json",
                br#"{"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_mesa.so.0"}}"#,
            ),
            ("/usr/lib/libEGL_mesa.so.0", b"plugin"),
            (
                "/usr/share/vulkan/icd.d/intel_icd.json",
                br#"{"file_format_version": "1.0.1", "ICD": {"library_path": "/usr/lib/libvulkan_intel.so", "api_version": "1.4.363"}}"#,
            ),
            ("/usr/lib/libvulkan_intel.so", b"plugin"),
            ("/usr/share/vulkan/implicit_layer.d/device_select.json", LAYER.as_bytes()),
            ("/usr/lib/libVkLayer_MESA_device_select.so", b"plugin"),
            ("/usr/share/vulkan/explicit_layer.d/relative.json", EXPLICIT.as_bytes()),
            ("/usr/lib/libVkLayer_relative.so", b"plugin"),
            (
                "/opt/vendor/egl/vendor.json",
                br#"{"file_format_version": "1.0.0", "ICD": {"library_path": "lib/libEGL_vendor.so.0"}}"#,
            ),
            ("/opt/vendor/egl/lib/libEGL_vendor.so.0", b"plugin"),
            // A vendor whose library the tree lacks: no working entry.
            (
                "/usr/share/glvnd/egl_vendor.d/70_gone.json",
                br#"{"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_gone.so.0"}}"#,
            ),
            // A driver's manifest laid by a link, whose library the loader
            // finds relative to the directory the link is in.
            (
                "/opt/vendor/vulkan/icd.json",
                br#"{"file_format_version": "1.0.1", "ICD": {"library_path": "../../../lib/libvulkan_linked.so", "api_version": "1.4.363"}}"#,
            ),
            ("/usr/lib/libvulkan_linked.so", b"plugin"),
            (
                "/usr/lib/gtk-4.0/4.0.0/media/giomodule.cache",
                b"libmedia-gstreamer.so: gtk-media-file,gio-vfs\n",
            ),
            ("/usr/lib/gtk-4.0/4.0.0/media/libmedia-gstreamer.so", b"plugin"),
            ("/usr/lib/gbm/dri_gbm.so", b"plugin"),
            ("/usr/lib/gbm/README", b"not a backend"),
        ]
    }

    /// PipeWire's and WirePlumber's files of `tree()`.
    fn pipewire_files() -> Vec<(&'static str, &'static [u8])> {
        vec![
            (
                "/usr/share/pipewire/pipewire.conf",
                b"context.properties = { module.sub = true }\n\
                  context.spa-libs = { support.* = support/libspa-support }\n\
                  context.modules = [\n\
                    { name = libpipewire-module-rt flags = [ ifexists nofail ] }\n\
                    { name = libpipewire-module-protocol-native }\n\
                  ]\n",
            ),
            (
                "/usr/share/pipewire/pipewire.conf.d/sub.conf",
                b"context.modules = [\n\
                    { name = libpipewire-module-sub condition = [ { module.sub = true } ] }\n\
                  ]\n",
            ),
            ("/usr/lib/spa-0.2/support/libspa-support.so", b"plugin"),
            ("/usr/lib/pipewire-0.3/libpipewire-module-protocol-native.so", b"plugin"),
            ("/usr/lib/pipewire-0.3/libpipewire-module-adapter.so", b"plugin"),
            ("/usr/lib/pipewire-0.3/libpipewire-module-client-node.so", b"plugin"),
            ("/usr/lib/pipewire-0.3/below/libpipewire-module-sub.so", b"plugin"),
            (
                "/usr/share/wireplumber/wireplumber.conf",
                b"wireplumber.profiles = { main = { support.settings = required \
                  support.client-context = required } }\n\
                  wireplumber.components = [\n\
                    { name = libwireplumber-module-settings, type = module, provides = support.settings }\n\
                    { name = libpipewire-module-adapter, type = pw-module }\n\
                    { name = client-context, type = built-in, provides = support.client-context, \
                      arguments = { context.modules = [ { name = libpipewire-module-client-node } ] } }\n\
                  ]\n",
            ),
            ("/usr/share/wireplumber/wireplumber.conf.d/local.conf", b"x = { }\n"),
            ("/usr/lib/wireplumber-0.5/libwireplumber-module-settings.so", b"plugin"),
        ]
    }

    /// The composition of `tree()`, each file held by its package, and
    /// what was not drawn.
    fn composed() -> (Composition, Vec<Undrawn>) {
        let rootfs = tree();
        let mut builder = Builder::new();
        let undrawn = draw(&rootfs, &Tree::System, &owner, &mut builder);
        for key in rootfs.entries().keys() {
            let path = format!("/{key}");
            let Some(package) = package_of(&path) else {
                continue;
            };
            let file = Node::File(File {
                tree: Tree::System,
                path: TreePath::read(&path).expect("a path"),
            });
            let package = Node::Component(package);
            builder.node(package.clone()).node(file.clone()).edge(
                package,
                Relation::Contains,
                file,
                Reason {
                    derivation: Derivation::Listed,
                    evidence: String::new(),
                },
            );
        }
        let composition = builder.build().expect("the grammar admits every edge");
        (composition, undrawn)
    }

    /// The edges of `tree()`, one a line, and what was not drawn.
    fn drawn() -> (String, Vec<Undrawn>) {
        let (composition, undrawn) = composed();
        let graph = composition.graph();
        let canonical = graph
            .nodes()
            .flat_map(|at| {
                graph
                    .dependencies(at)
                    .map(|step| {
                        format!(
                            "{} {} {} {}",
                            step.from, step.relation, step.to, step.reason
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        (canonical, undrawn)
    }

    /// Verifies: REQ-IMAGE-336. Technique: scenario, partition. Oracle: specification.
    /// Each need research depmodel §5.6's table of typed needs resolves
    /// through a registry -- `egl:vendor`, `vulkan:icd`, `gbm:backend`,
    /// `gio:tls-backend`, `pixbuf:<mime>`, `gtk:media-backend`, and §5.2's
    /// `p11:module` --, written as a need writes it, is met in a tree with
    /// a working entry of it: its slot reaches, over what §5.5 follows --
    /// `has-member`, `contains` and hard `requires` --, exactly the package
    /// of each working entry and the package of the plugin the entry loads,
    /// and no package of an entry whose plugin the tree lacks (a vendor's
    /// and opensc's module). `gst:element:<name>` is drawn by no registry
    /// here: GStreamer's elements come from M24.23's recipe outputs
    /// (debianexit item 6). Held to: the coordinator's ruling on the
    /// review's first finding (a role slot of each package with a working
    /// manifest, beside the library's slot the manifest needs).
    #[test]
    fn every_need_a_registry_meets_resolves_to_the_packages_of_its_working_entries() {
        let (composition, _) = composed();
        let graph = composition.graph();
        for (need, packages) in [
            ("egl:vendor", &["libegl-mesa0", "mesa", "vendor"][..]),
            ("vulkan:icd", &["mesa", "mesa-vulkan-drivers", "vendor"]),
            ("gbm:backend", &["libgbm"]),
            ("gio:tls-backend", &["glib-networking"]),
            ("pixbuf:image/png", &["gdk-pixbuf"]),
            ("gtk:media-backend", &["gtk-media"]),
            ("p11:module", &["p11-kit", "p11-kit-modules"]),
        ] {
            let slot = Node::read(&format!("interface:slot:{need}")).expect("a need's slot");
            let start = graph.node(&slot).expect("the need's slot is drawn");
            let reached: Vec<&str> = graph
                .closure(&[start], Direction::Dependencies, |relation| {
                    matches!(
                        relation,
                        Relation::HasMember
                            | Relation::Contains
                            | Relation::Requires(Strength::Hard)
                    )
                })
                .into_iter()
                .filter_map(|node| match &graph[node] {
                    Node::Component(Component::Debian(package)) => Some(package.name.as_str()),
                    _ => None,
                })
                .collect();
            assert_eq!(reached, packages, "{need}");
        }
    }

    /// Verifies: REQ-IMAGE-336. Technique: scenario, partition. Oracle: specification.
    /// Every registry of the base's layout draws, from its file, an edge to
    /// the slot of each plugin it names -- `requires` where its program
    /// fails without the plugin, `wants` where it goes on -- and makes the
    /// package of each plugin the tree holds the slot's member; a cache
    /// makes each package a member of the slot of each role its plugin
    /// has; a stack `/etc/pam.d` hides is not read, nor one in a vendor's
    /// directory, which Debian's libpam does not read; a library's load no
    /// metadata declares is drawn with its cause. Held to: decision 0264's
    /// rows `registry` and `undeclared`, and the composition's grammar,
    /// which refuses any other.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of every registry's edges, read best whole"
    )]
    fn every_registry_draws_its_slots_and_their_members() {
        let (canonical, _) = drawn();
        let member = |slot: &str, name: &str, file: &str| {
            format!(
                "interface:slot:{slot} has the member component:debian:{name}_1_amd64 registry: {file}"
            )
        };
        let need = |file: &str, relation: &str, slot: &str, evidence: &str| {
            format!("file:system:{file} {relation} interface:slot:{slot} registry: {evidence}")
        };
        let (glvnd, icd, layers) = (
            "/usr/share/glvnd/egl_vendor.d",
            "/usr/share/vulkan/icd.d",
            "/usr/share/vulkan",
        );
        let (pipewire, wireplumber) = (
            "/usr/share/pipewire/pipewire.conf",
            "/usr/share/wireplumber/wireplumber.conf",
        );
        let plumbed = "wireplumber.components";
        for edge in [
            need("/etc/pam.d/login", "requires", "pam:pam_unix.so", "line 1"),
            need("/etc/pam.d/login", "wants", "pam:pam_systemd.so", "line 2"),
            need("/etc/pam.d/login", "requires", "pam:pam_gone.so", "line 3"),
            // A hard need after a soft one of the same slot is said by its
            // own line.
            need("/etc/pam.d/other", "requires", "pam:pam_local.so", "line 2"),
            member(
                "pam:pam_unix.so",
                "libpam-modules",
                "/usr/lib/security/pam_unix.so",
            ),
            member(
                "pam:pam_systemd.so",
                "libpam-modules",
                "/usr/lib/security/pam_systemd.so",
            ),
            need(
                "/etc/nsswitch.conf",
                "wants",
                "nss:systemd",
                "line 1: passwd",
            ),
            need("/etc/nsswitch.conf", "requires", "nss:sss", "line 3: group"),
            member("nss:systemd", "systemd", "/usr/lib/libnss_systemd.so.2"),
            need(
                "/usr/lib/gconv/gconv-modules",
                "wants",
                "gconv:UTF-16",
                "line 1",
            ),
            member("gconv:UTF-16", "libc6", "/usr/lib/gconv/UTF-16.so"),
            // A manifest needs its library's slot -- `requires` where its
            // package, the tree holding the library, is a member of the
            // role's, whose entry works only with it; `wants` where not.
            need(
                &format!("{glvnd}/50_mesa.json"),
                "requires",
                "egl:libEGL_mesa.so.0",
                "ICD.library_path: libEGL_mesa.so.0",
            ),
            member("egl:libEGL_mesa.so.0", "mesa", "/usr/lib/libEGL_mesa.so.0"),
            member(
                "egl:vendor",
                "libegl-mesa0",
                &format!("{glvnd}/50_mesa.json"),
            ),
            need(
                &format!("{glvnd}/70_gone.json"),
                "wants",
                "egl:libEGL_gone.so.0",
                "ICD.library_path: libEGL_gone.so.0",
            ),
            // A library named relative to a vendor's manifest is beside the
            // file its link leads to, its slot the path in its one spelling.
            need(
                &format!("{glvnd}/60_vendor.json"),
                "requires",
                "egl:/opt/vendor/egl/lib/libEGL_vendor.so.0",
                "ICD.library_path: lib/libEGL_vendor.so.0",
            ),
            member(
                "egl:/opt/vendor/egl/lib/libEGL_vendor.so.0",
                "vendor",
                "/opt/vendor/egl/lib/libEGL_vendor.so.0",
            ),
            member("egl:vendor", "vendor", "/opt/vendor/egl/vendor.json"),
            need(
                &format!("{icd}/intel_icd.json"),
                "requires",
                "vulkan:/usr/lib/libvulkan_intel.so",
                "ICD.library_path: /usr/lib/libvulkan_intel.so",
            ),
            member(
                "vulkan:/usr/lib/libvulkan_intel.so",
                "mesa",
                "/usr/lib/libvulkan_intel.so",
            ),
            member(
                "vulkan:icd",
                "mesa-vulkan-drivers",
                &format!("{icd}/intel_icd.json"),
            ),
            // A driver's library named relative to its manifest is in the
            // directory the link was found in.
            need(
                &format!("{icd}/linked_icd.json"),
                "requires",
                "vulkan:/usr/lib/libvulkan_linked.so",
                "ICD.library_path: ../../../lib/libvulkan_linked.so",
            ),
            member(
                "vulkan:/usr/lib/libvulkan_linked.so",
                "mesa",
                "/usr/lib/libvulkan_linked.so",
            ),
            member("vulkan:icd", "vendor", "/opt/vendor/vulkan/icd.json"),
            need(
                &format!("{layers}/implicit_layer.d/device_select.json"),
                "wants",
                "vulkan:libVkLayer_MESA_device_select.so",
                "VK_LAYER_MESA_device_select: library_path: libVkLayer_MESA_device_select.so",
            ),
            member(
                "vulkan:libVkLayer_MESA_device_select.so",
                "mesa",
                "/usr/lib/libVkLayer_MESA_device_select.so",
            ),
            // A layer's library named relative to its manifest's directory.
            need(
                &format!("{layers}/explicit_layer.d/relative.json"),
                "wants",
                "vulkan:/usr/lib/libVkLayer_relative.so",
                "VK_LAYER_relative: library_path: ../../../lib/libVkLayer_relative.so",
            ),
            member(
                "vulkan:/usr/lib/libVkLayer_relative.so",
                "mesa",
                "/usr/lib/libVkLayer_relative.so",
            ),
            member(
                "gio:tls-backend",
                "glib-networking",
                "/usr/lib/gio/modules/libgiognutls.so",
            ),
            member(
                "gtk:media-backend",
                "gtk-media",
                "/usr/lib/gtk-4.0/4.0.0/media/libmedia-gstreamer.so",
            ),
            member("gbm:backend", "libgbm", "/usr/lib/gbm/dri_gbm.so"),
            member(
                "pixbuf:image/png",
                "gdk-pixbuf",
                "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-png.so",
            ),
            need(
                "/etc/pkcs11/modules/opensc.module",
                "requires",
                "p11:/usr/lib/opensc-pkcs11.so",
                "module: /usr/lib/opensc-pkcs11.so",
            ),
            // A module not critical, and held: its package a member of the
            // role's slot, its library `requires`d.
            need(
                "/usr/share/p11-kit/modules/p11-kit-trust.module",
                "requires",
                "p11:p11-kit-trust.so",
                "module: p11-kit-trust.so",
            ),
            member(
                "p11:p11-kit-trust.so",
                "p11-kit",
                "/usr/lib/pkcs11/p11-kit-trust.so",
            ),
            member(
                "p11:module",
                "p11-kit-modules",
                "/usr/share/p11-kit/modules/p11-kit-trust.module",
            ),
            need(
                pipewire,
                "wants",
                "spa:support.*",
                "context.spa-libs: support/libspa-support",
            ),
            member(
                "spa:support.*",
                "pipewire",
                "/usr/lib/spa-0.2/support/libspa-support.so",
            ),
            need(
                pipewire,
                "wants",
                "pipewire:libpipewire-module-rt",
                "context.modules: libpipewire-module-rt",
            ),
            need(
                pipewire,
                "requires",
                "pipewire:libpipewire-module-protocol-native",
                "context.modules: libpipewire-module-protocol-native",
            ),
            need(
                "/usr/share/pipewire/pipewire.conf.d/sub.conf",
                "requires",
                "pipewire:libpipewire-module-sub",
                "context.modules: libpipewire-module-sub",
            ),
            member(
                "pipewire:libpipewire-module-sub",
                "pipewire",
                "/usr/lib/pipewire-0.3/below/libpipewire-module-sub.so",
            ),
            need(
                wireplumber,
                "requires",
                "wireplumber:libwireplumber-module-settings.so",
                &format!("{plumbed}: support.settings"),
            ),
            member(
                "wireplumber:libwireplumber-module-settings.so",
                "wireplumber",
                "/usr/lib/wireplumber-0.5/libwireplumber-module-settings.so",
            ),
            need(
                wireplumber,
                "requires",
                "pipewire:libpipewire-module-adapter",
                &format!("{plumbed}: libpipewire-module-adapter"),
            ),
            member(
                "pipewire:libpipewire-module-adapter",
                "pipewire",
                "/usr/lib/pipewire-0.3/libpipewire-module-adapter.so",
            ),
            // A component's own context: each of its sections said by the
            // component.
            need(
                wireplumber,
                "requires",
                "pipewire:libpipewire-module-client-node",
                &format!(
                    "{plumbed}: support.client-context: context.modules: libpipewire-module-client-node"
                ),
            ),
            need(
                wireplumber,
                "wants",
                "spa:audio.convert.*",
                &format!(
                    "{plumbed}: support.client-context: context.spa-libs: audioconvert/libspa-audioconvert"
                ),
            ),
            member(
                "pipewire:libpipewire-module-client-node",
                "pipewire",
                "/usr/lib/pipewire-0.3/libpipewire-module-client-node.so",
            ),
        ] {
            assert!(
                canonical.lines().any(|line| line == edge),
                "{edge}\nin\n{canonical}"
            );
        }
        let undeclared = "file:system:/usr/lib/libtss2-tctildr.so.0 wants \
            interface:soname:libtss2-tcti-device.so.0 undeclared: tpm2-tss 4.2.3: given no TCTI";
        assert!(
            canonical.lines().any(|line| line.starts_with(undeclared)),
            "{undeclared}\nin\n{canonical}"
        );
        // A stack /etc/pam.d hides, one in a vendor's directory alone, one
        // its reader refuses, a module PAM finds nowhere and a switch's
        // built-in services: no member, and no edge.
        for absent in [
            "slot:pam:pam_hidden.so",
            "slot:pam:pam_vendored.so",
            "file:system:/usr/share/pam/pam.d/vendored requires",
            "file:system:/usr/lib/pam.d/login requires",
            "file:system:/usr/lib/pam.d/broken requires",
            "interface:slot:pam:pam_gone.so has",
            "slot:nss:files",
            "slot:nss:dns",
            // A p11-kit module whose library the tree lacks makes its
            // package no member of the role's slot; a file of GBM's
            // directory not named as a backend is none.
            "interface:slot:p11:module has the member component:debian:base",
            "registry: /usr/lib/gbm/README",
            // A vendor whose library the tree lacks makes its package no
            // member of the role's slot; an extension point of GTK's media
            // directory other than its own fills no slot.
            "has the member component:debian:gone-egl",
            "interface:slot:gio:vfs",
        ] {
            assert!(!canonical.contains(absent), "{absent}\nin\n{canonical}");
        }
    }

    /// Verifies: REQ-IMAGE-336. Technique: partition. Oracle: specification.
    /// What a registry does not say is never drawn as a guess but said,
    /// with its file: a registry its reader refuses, a plugin no package
    /// holds, a cache's plugin the tree lacks and the tree's plugin a cache
    /// does not list, a p11-kit module's file of no name p11-kit reads it
    /// by, and a fragment of WirePlumber's that merges into its sections
    /// (the owner's 2026-12-23: detect, never repair). Held to: the kinds
    /// of [`Undrawn`].
    #[test]
    fn what_a_registry_does_not_say_is_said_never_drawn() {
        let (_, undrawn) = drawn();
        let said: Vec<String> = undrawn
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect();
        assert_eq!(
            said,
            [
                "/usr/lib/security/pam_local.so is a plugin, a manifest or a catalogue and belongs \
                 to no package",
                "/usr/lib/pam.d/broken is no registry its program reads as it is written: line 1: \
                 illegal module type: acount",
                "/usr/lib/gconv/gconv-modules.cache is no registry its program reads as it is \
                 written: it is glibc's cache of converters, which is not read here",
                "/usr/lib/gconv/gconv-modules.d/clash.conf is no registry its program reads as it \
                 is written: line 1: UTF-16// is a set a module converts from",
                "/usr/lib/gio/modules/giomodule.cache lists /usr/lib/gio/modules/libgone.so, which \
                 the tree lacks",
                "/usr/lib/gio/modules/libextra.so is not in /usr/lib/gio/modules/giomodule.cache",
                "/usr/lib/gtk-4.0/4.0.0/media/giomodule.cache lists the extension point gio-vfs, \
                 which only GTK's own scan of its directory loads and no slot holds",
                "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-x.so is not in \
                 /usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache",
                "/usr/share/p11-kit/modules/README is no name p11-kit reads a module by",
                "/usr/share/wireplumber/wireplumber.conf.d/local.conf is a fragment of \
                 WirePlumber's configuration, which is not read here",
            ]
        );
    }

    /// Verifies: REQ-IMAGE-350. Technique: partition. Oracle: specification.
    /// A catalogue is drawn by its place alone: the package of each
    /// `<locale>/LC_MESSAGES/<domain>.mo` file below the locale directory
    /// a member of `gettext:<domain>`, the file its evidence, two
    /// languages of one package one member; a link there that leads to a
    /// catalogue drawn as the catalogue it leads to, as for `needs::listed`
    /// a recipe's link; a catalogue no package holds said with its file; a
    /// link that leads nowhere, a file of another kind or place drawn not.
    /// Held to: `bindtextdomain(3)`'s lookup of a domain's catalogue, which
    /// opens through a link.
    #[test]
    fn a_catalogue_makes_its_package_a_member_of_its_text_domain_s_slot() {
        let mut rootfs = Rootfs::new();
        for path in [
            "/usr/share/locale/de/LC_MESSAGES/clocks.mo",
            "/usr/share/locale/fr/LC_MESSAGES/clocks.mo",
            "/usr/share/locale/de/LC_MESSAGES/stray.mo",
            "/usr/share/locale/de/LC_MESSAGES/notes.txt",
            "/usr/share/locale/de/clocks.mo",
        ] {
            rootfs.write(path, b"catalogue", 0o644).expect("written");
        }
        rootfs
            .link(
                "/usr/share/locale/it/LC_MESSAGES/linked.mo",
                "/usr/share/locale/de/LC_MESSAGES/clocks.mo",
            )
            .expect("linked");
        rootfs
            .link(
                "/usr/share/locale/it/LC_MESSAGES/gone.mo",
                "/usr/share/locale/it/LC_MESSAGES/none.mo",
            )
            .expect("linked");
        let owner = |path: &str| {
            (!path.contains("stray")).then(|| Owner {
                component: package("clocks"),
                project: "clocks".to_owned(),
            })
        };
        let mut builder = Builder::new();
        let said: Vec<String> = draw(&rootfs, &Tree::System, &owner, &mut builder)
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect();
        assert_eq!(
            said,
            [
                "/usr/share/locale/de/LC_MESSAGES/stray.mo is a plugin, a manifest or a catalogue \
              and belongs to no package"
            ]
        );
        let composition = builder.build().expect("the grammar admits every edge");
        let graph = composition.graph();
        let edges: Vec<String> = graph
            .nodes()
            .flat_map(|at| {
                graph
                    .dependencies(at)
                    .map(|step| {
                        format!(
                            "{} {} {} {}",
                            step.from, step.relation, step.to, step.reason
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        assert_eq!(
            edges,
            [
                "interface:slot:gettext:clocks has the member component:debian:clocks_1_amd64 \
              registry: /usr/share/locale/de/LC_MESSAGES/clocks.mo",
                "interface:slot:gettext:linked has the member component:debian:clocks_1_amd64 \
              registry: /usr/share/locale/de/LC_MESSAGES/clocks.mo",
            ]
        );
    }

    /// Verifies: REQ-IMAGE-336. Technique: partition. Oracle: specification.
    /// A path is spelled once: each `.` and empty part left out, each `..`
    /// taking the part before it away, and none past the root, so that two
    /// manifests naming one library two ways name one slot. Held to:
    /// path resolution of POSIX.1-2024 (4.16) where no part is a link.
    #[test]
    fn a_path_named_two_ways_is_spelled_once() {
        for (path, spelled) in [
            ("usr/lib/x.so", "usr/lib/x.so"),
            ("usr/share/vulkan/icd.d/../../../lib/x.so", "usr/lib/x.so"),
            ("usr/./lib//x.so", "usr/lib/x.so"),
            ("../../usr/lib/x.so", "usr/lib/x.so"),
        ] {
            assert_eq!(lexical(path), spelled, "{path}");
        }
    }

    /// What `files` alone say undrawn, each said once.
    fn said_of(files: &[(&str, &[u8])]) -> Vec<String> {
        let mut rootfs = Rootfs::new();
        for (path, contents) in files {
            rootfs.write(path, contents, 0o644).expect("written");
        }
        let mut builder = Builder::new();
        draw(&rootfs, &Tree::System, &owner, &mut builder)
            .iter()
            .map(|undrawn| atomos_error::said(undrawn))
            .collect()
    }

    /// Verifies: REQ-IMAGE-336. Technique: fault-injection, partition. Oracle: specification.
    /// Every registry its reader refuses or that is no text, every plugin
    /// whose name a slot cannot carry and every library no search finds
    /// is said with its file, family by family, and nothing drawn of it: a
    /// stack that is no UTF-8, a switch, a list, two lists that clash, a
    /// vendor's, a driver's and a layer's manifest, a cache of modules and
    /// one of loaders, a p11-kit module merged, refused or remote, and
    /// PipeWire's and WirePlumber's configuration. Held to: the kinds of
    /// [`Undrawn`] and [`Refused`].
    #[test]
    fn every_refusal_and_unspelled_name_is_said_by_its_file() {
        let vendor = |library: &str| {
            format!(r#"{{"file_format_version":"1.0.0","ICD":{{"library_path":"{library}"}}}}"#)
        };
        let (control, missing, role) =
            (vendor("\\u0001"), vendor("libnone.so.0"), vendor("vendor"));
        let errant: Vec<(&str, &[u8])> = vec![
            ("/etc/pam.d/bytes", b"\xff\n"),
            ("/etc/pam.d/odd", b"auth required pam_\x01.so\nauth required /usr/lib/security/pam_abs.so\n"),
            ("/etc/pam.d/lo\x01gin", b"auth required pam_unix.so\n"),
            ("/etc/nsswitch.conf", b"passwd: files"),
            ("/usr/lib/gconv/gconv-modules", b"alias A// B//\nmodule C// D// x\x01 1\nmodule E// F// /usr/lib/gconv/abs 1\n"),
            ("/usr/lib/gconv/gconv-modules.d/a.conf", b"alias A// G//\n"),
            ("/usr/lib/gconv/gconv-modules.d/b.conf", b"module A// H// m 1\n"),
            ("/usr/lib/gconv/gconv-modules.d/c.conf", b"bogus\n"),
            // A conversion another list converts, which glibc keeps once:
            // alone, and before or after an alias another list names.
            ("/usr/lib/gconv/gconv-modules.d/d.conf", b"module E// F// other 1\n"),
            ("/usr/lib/gconv/gconv-modules.d/e.conf", b"module E// F// w 1\nalias A// R//\n"),
            ("/usr/lib/gconv/gconv-modules.d/f.conf", b"alias A// S//\nmodule E// F// v 1\n"),
            ("/usr/share/glvnd/egl_vendor.d/10_bad.json", b"{"),
            ("/usr/share/glvnd/egl_vendor.d/20_control.json", control.as_bytes()),
            ("/usr/share/glvnd/egl_vendor.d/40_missing.json", missing.as_bytes()),
            // A library named as a role is: its slot would be the role's.
            ("/usr/share/glvnd/egl_vendor.d/50_role.json", role.as_bytes()),
            ("/usr/share/vulkan/icd.d/bad.json", b"{"),
            ("/usr/share/vulkan/explicit_layer.d/bad.json", b"[]"),
            ("/usr/lib/gio/modules/giomodule.cache", b"bogus\n"),
            ("/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache", b"\xff"),
            ("/etc/pkcs11/modules/same.module", b"module: a.so\n"),
            ("/usr/share/p11-kit/modules/same.module", b"module: b.so\n"),
            ("/usr/share/p11-kit/modules/bad.module", b"[x]\n"),
            ("/usr/share/p11-kit/modules/remote.module", b"remote: |ssh\n"),
            ("/usr/share/p11-kit/modules/control.module", b"module: \x01\n"),
            ("/usr/share/pipewire/bad.conf", b"x = ["),
            ("/usr/share/pipewire/README", b"not a configuration\n"),
            (
                "/usr/share/pipewire/control.conf",
                b"context.spa-libs = { \"\\u0001\" = a/b }\ncontext.modules = [ { name = \"\\u0001\" } ]\n",
            ),
            ("/usr/share/wireplumber/wireplumber.conf", b"x = ["),
        ];
        let said = said_of(&errant);
        for expected in [
            "/etc/pam.d/bytes is no registry its program reads as it is written: it is no UTF-8 text",
            "/etc/pam.d/odd names pam_\u{1}.so",
            "/etc/nsswitch.conf is no registry",
            "/usr/lib/gconv/gconv-modules names x\u{1}",
            "/usr/lib/gconv/gconv-modules.d/a.conf is no registry its program reads as it is written: \
             line 1: the alias A// a second time",
            "/usr/lib/gconv/gconv-modules.d/b.conf is no registry its program reads as it is written: \
             line 1: A// is an alias's name",
            "/usr/lib/gconv/gconv-modules.d/c.conf is no registry",
            "/usr/lib/gconv/gconv-modules.d/d.conf is no registry its program reads as it is written: \
             line 1: the conversion from E// to F// a second time",
            "/usr/lib/gconv/gconv-modules.d/e.conf is no registry its program reads as it is written: \
             line 1: the conversion from E// to F// a second time",
            "/usr/lib/gconv/gconv-modules.d/f.conf is no registry its program reads as it is written: \
             line 1: the alias A// a second time",
            "/usr/share/glvnd/egl_vendor.d/10_bad.json is no registry",
            "/usr/share/glvnd/egl_vendor.d/20_control.json names \u{1}",
            "/usr/share/glvnd/egl_vendor.d/50_role.json names vendor, which no slot's key can carry",
            "/usr/share/vulkan/icd.d/bad.json is no registry",
            "/usr/share/vulkan/explicit_layer.d/bad.json is no registry",
            "/usr/lib/gio/modules/giomodule.cache is no registry",
            "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache is no registry its program reads as it is \
             written: it is no UTF-8 text",
            "/usr/share/p11-kit/modules/same.module is a p11-kit module of a name another one has",
            "/usr/share/p11-kit/modules/bad.module is no registry",
            "/usr/share/p11-kit/modules/control.module names \u{1}",
            "/usr/share/pipewire/bad.conf is no registry",
            "/usr/share/pipewire/control.conf names \u{1}",
            "/usr/share/wireplumber/wireplumber.conf is no registry",
        ] {
            assert!(
                said.iter().any(|line| line.starts_with(expected)),
                "{expected:?}\nin\n{said:#?}"
            );
        }
        // A loader without an absolute path, and one whose type a slot
        // cannot carry; a WirePlumber module so named, and virtual
        // components, which load nothing, one only wanted.
        let loaders = b"\"relative.so\"\n\"x\" 0 \"d\" \"D\"\n\"image/x\" \"\"\n\"x\" \"\"\n\n\
            \"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/y.so\"\n\"y\" 0 \"d\" \"D\"\n\"\\001\" \"\"\n\"y\" \"\"\n\n";
        let plumbing = b"wireplumber.profiles = { main = { } }\n\
            wireplumber.components = [ { name = \"\\u0001\", type = module }\n\
              { name = v, type = virtual, wants = [ b ] } { name = w, type = virtual, provides = b } ]\n";
        let said = said_of(&[
            ("/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache", loaders),
            ("/usr/share/wireplumber/wireplumber.conf", plumbing),
        ]);
        for expected in [
            "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache names relative.so",
            "/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache names \u{1}",
            "/usr/share/wireplumber/wireplumber.conf names lib\u{1}.so",
        ] {
            assert!(
                said.iter().any(|line| line.starts_with(expected)),
                "{expected:?}\nin\n{said:#?}"
            );
        }
    }
}
