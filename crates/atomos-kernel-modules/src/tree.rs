// SPDX-License-Identifier: Apache-2.0

//! A kernel's module tree as `depmod` describes it, its files together:
//! what a name resolves to, the order `modprobe` loads a module in, and the
//! modules a set of roots carries -- the one place each is decided, for the
//! build that lays an initramfs and for `atomos-init`, which loads from it.
//!
//! **A name** given to `modprobe` or by a soft dependency resolves as kmod's
//! `kmod_module_new_from_lookup` resolves it: to the module of that name
//! where the tree has its file; otherwise to every module an alias of which
//! matches it, in `modules.alias`'s order; otherwise to nothing -- a module
//! built in, or none.
//!
//! **The order a module loads in** is kmod 34's
//! (`__kmod_module_get_probe_list`), measured against `modprobe
//! --show-depends`: each module it needs, from the end of its line of
//! `modules.dep`, then the module itself, each wrapped in its own soft
//! dependency -- what it places before, with everything those need, then
//! it, then what it places after; a module visited once as what is loaded,
//! each file listed once, where it first comes.
//!
//! **What a set of roots carries** is every module in the load order of
//! each root. A weak dependency (`weakdep`) is read and drawn as an edge,
//! and carried by none: it is a module the kernel may ask `modprobe` for
//! while a driver binds a device, and atomos's initramfs has no `modprobe`
//! to ask -- `atomos-init` loads every module itself, by its load order --
//! so a module carried for it would never load. Linux 7.3 declares none
//! (`MODULE_WEAKDEP`, 0 uses in 7.3.10's sources, 2026-12-23).

use std::collections::BTreeSet;

use crate::Name;
use crate::aliases::Aliases;
use crate::builtin::Builtin;
use crate::dependencies::{Dependencies, Module};
use crate::soft::Soft;

/// A kernel's module tree, as its files describe it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tree {
    dependencies: Dependencies,
    soft: Soft,
    aliases: Aliases,
    builtin: Builtin,
}

impl Tree {
    /// The tree its files describe.
    #[must_use]
    pub fn new(dependencies: Dependencies, soft: Soft, aliases: Aliases, builtin: Builtin) -> Self {
        Self {
            dependencies,
            soft,
            aliases,
            builtin,
        }
    }

    /// Its `modules.dep`.
    #[must_use]
    pub fn dependencies(&self) -> &Dependencies {
        &self.dependencies
    }

    /// Its soft and weak dependencies.
    #[must_use]
    pub fn soft(&self) -> &Soft {
        &self.soft
    }

    /// Its aliases.
    #[must_use]
    pub fn aliases(&self) -> &Aliases {
        &self.aliases
    }

    /// Its modules built into the kernel.
    #[must_use]
    pub fn builtin(&self) -> &Builtin {
        &self.builtin
    }

    /// The modules of the tree a name -- a module's, an alias, a modalias --
    /// resolves to, in the order kmod resolves them: the module of that
    /// name where the tree has its file, else every module an alias of
    /// which matches it that the tree has a file of. None for a module
    /// built in, or a name nothing answers to.
    #[must_use]
    pub fn resolve(&self, name: &str) -> Vec<&Module> {
        if let Some(module) = self.dependencies.module(&Name::new(name)) {
            return vec![module];
        }
        self.aliases
            .modules(name)
            .into_iter()
            .filter_map(|module| self.dependencies.module(module))
            .collect()
    }

    /// Whether `name` is a module the kernel can have: one the tree has a
    /// file of, or one built in.
    #[must_use]
    pub fn knows(&self, name: &Name) -> bool {
        self.dependencies.module(name).is_some() || self.builtin.contains(name)
    }

    /// The module files to load for the module `name`, in the order
    /// `modprobe` loads them, each once; none for a module the tree has no
    /// file of -- one built in is there already.
    #[must_use]
    pub fn load_order(&self, name: &Name) -> Vec<&Module> {
        let Some(module) = self.dependencies.module(name) else {
            return Vec::new();
        };
        let mut probe = Probe {
            tree: self,
            visited: BTreeSet::new(),
            order: Vec::new(),
        };
        probe.list(module);
        let mut seen = BTreeSet::new();
        probe
            .order
            .into_iter()
            .filter(|module| seen.insert(module.path.as_str()))
            .collect()
    }

    /// Whether loading the module `name` requires `file` to load: the
    /// module itself and what its `modules.dep` line names. What only a
    /// soft dependency places around one of them may fail, as modprobe lets
    /// it (kmod's `required`): a driver for another processor's
    /// instructions refuses a machine without them, and the module asked
    /// for loads anyway.
    #[must_use]
    pub fn requires(&self, name: &Name, file: &Module) -> bool {
        self.dependencies
            .module(name)
            .is_some_and(|module| module.path == file.path || module.needs.contains(&file.path))
    }

    /// The modules the roots carry: every module of each root's load
    /// order. A root the tree has no file of adds nothing.
    #[must_use]
    pub fn carried(&self, roots: impl IntoIterator<Item = Name>) -> BTreeSet<Name> {
        roots
            .into_iter()
            .flat_map(|root| self.load_order(&root))
            .map(Module::name)
            .collect()
    }

    /// The tree of the modules `names` names alone, every module each needs
    /// among them: its `modules.dep`, the soft and weak dependencies and
    /// the aliases of those modules -- what an initramfs carries of the
    /// kernel's tree, with the files `atomos-init` reads it by.
    #[must_use]
    pub fn restricted(&self, names: &BTreeSet<Name>) -> Self {
        let dependencies = self.dependencies.restricted(names);
        let kept: BTreeSet<Name> = dependencies.modules().map(Module::name).collect();
        Self {
            soft: self.soft.restricted(&kept),
            aliases: self.aliases.restricted(&kept),
            dependencies,
            builtin: Builtin::default(),
        }
    }
}

/// kmod's walk of what to load for a module: what has been visited as a
/// module to load, and the files listed so far.
///
/// kmod recurses (`__kmod_module_get_probe_list` and
/// `__kmod_module_fill_softdep` call each other once a module of a chain
/// of soft dependencies); this walk takes the same steps in the same order
/// from a stack of its own, so that a chain as long as the tree's lines
/// can make costs memory and never the thread's stack (CONTRIBUTING.md
/// §7, C-DEPTH-1): the tree is read from the kernel's package and from
/// whatever a person lays beside an image.
struct Probe<'a> {
    tree: &'a Tree,
    visited: BTreeSet<Name>,
    order: Vec<&'a Module>,
}

/// One step of the walk, as kmod takes it.
enum Step<'a> {
    /// A module to load (`__kmod_module_get_probe_list`): once, what it
    /// needs from the end of its line, each with its soft dependency, then
    /// it with its own.
    List(&'a Module),
    /// A module with its soft dependency around it
    /// (`__kmod_module_fill_softdep`): what it places before, each a module
    /// to load, then it, then what it places after.
    Place(&'a Module),
    /// A module listed.
    Listed(&'a Module),
}

impl<'a> Probe<'a> {
    /// The walk from `module`, each step's own steps taken before the steps
    /// after it, as a recursion would take them.
    fn list(&mut self, module: &'a Module) {
        let mut steps = vec![Step::List(module)];
        while let Some(step) = steps.pop() {
            let at = steps.len();
            match step {
                Step::List(module) => {
                    if !self.visited.insert(module.name()) {
                        continue;
                    }
                    // Every need has a line of its own: the reader refuses
                    // one without.
                    let tree = self.tree;
                    steps.extend(
                        module
                            .needs
                            .iter()
                            .rev()
                            .filter_map(|need| tree.dependencies.at(need))
                            .map(Step::Place),
                    );
                    steps.push(Step::Place(module));
                }
                Step::Place(module) => {
                    let softdep = self.tree.soft.softdep(&module.name());
                    if let Some(softdep) = softdep {
                        for name in &softdep.placement.pre {
                            steps.extend(self.tree.resolve(name).into_iter().map(Step::List));
                        }
                    }
                    steps.push(Step::Listed(module));
                    if let Some(softdep) = softdep {
                        for name in &softdep.placement.post {
                            steps.extend(self.tree.resolve(name).into_iter().map(Step::List));
                        }
                    }
                }
                Step::Listed(module) => self.order.push(module),
            }
            // The steps just made are taken first, in the order they were
            // made: a stack pops them last first.
            steps[at..].reverse();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;

    use super::Tree;
    use crate::{Name, aliases, builtin, dependencies, soft};

    /// A tree of Linux 7.3's modules, as `depmod` writes its files: ext4
    /// with what it needs and its soft dependency on an alias two modules
    /// answer to, FAT, and USB's host controllers, one placing another
    /// before it.
    fn tree(softdep: &str, weakdep: &str) -> Tree {
        Tree::new(
            dependencies::read(
                "kernel/fs/ext4/ext4.ko.zst: kernel/lib/crc16.ko.zst kernel/fs/mbcache.ko.zst kernel/fs/jbd2/jbd2.ko.zst\n\
                 kernel/fs/jbd2/jbd2.ko.zst:\n\
                 kernel/fs/mbcache.ko.zst:\n\
                 kernel/lib/crc16.ko.zst:\n\
                 kernel/crypto/crc32c_generic.ko.zst:\n\
                 kernel/arch/x86/crypto/crc32c-intel.ko.zst:\n\
                 kernel/fs/fat/fat.ko.zst:\n\
                 kernel/fs/fat/vfat.ko.zst: kernel/fs/fat/fat.ko.zst\n\
                 kernel/drivers/usb/host/ehci-pci.ko.zst: kernel/drivers/usb/host/ehci-hcd.ko.zst\n\
                 kernel/drivers/usb/host/ehci-hcd.ko.zst:\n\
                 kernel/drivers/usb/host/uhci-hcd.ko.zst:\n",
            )
            .expect("modules.dep"),
            soft::read(&format!(
                "# Soft dependencies extracted from modules themselves.\n\
                 softdep ext4 pre: crypto-crc32c\n\
                 softdep jbd2 pre: crypto-crc32c\n\
                 softdep uhci_hcd pre: ehci_pci\n\
                 {softdep}{weakdep}"
            ))
            .expect("modules.softdep"),
            aliases::read(
                "alias crypto-crc32c crc32c_intel\n\
                 alias crypto-crc32c crc32c_generic\n\
                 alias fs-vfat vfat\n\
                 alias crypto-sha256 sha256\n",
            )
            .expect("modules.alias"),
            builtin::read("kernel/crypto/sha256.ko\n").expect("modules.builtin"),
        )
    }

    fn order(tree: &Tree, name: &str) -> Vec<String> {
        tree.load_order(&Name::new(name))
            .iter()
            .map(|module| module.name().to_string())
            .collect()
    }

    #[test]
    fn a_module_loads_as_modprobe_shows_it() {
        // Each expectation is `modprobe -d <tree> -C <config> --show-depends`
        // of kmod 34.2 over a tree of these modules (2026-12-23).
        let plain = tree("", "");
        assert_eq!(
            order(&plain, "ext4"),
            [
                "crc32c_intel",
                "crc32c_generic",
                "jbd2",
                "mbcache",
                "crc16",
                "ext4"
            ]
        );
        assert_eq!(order(&plain, "vfat"), ["fat", "vfat"]);
        assert_eq!(
            order(&plain, "uhci-hcd"),
            ["ehci_hcd", "ehci_pci", "uhci_hcd"]
        );
        assert_eq!(order(&plain, "crc16"), ["crc16"]);
        // A module built in, and one the tree does not have: nothing.
        assert_eq!(order(&plain, "sha256"), Vec::<String>::new());
        assert_eq!(order(&plain, "nothing"), Vec::<String>::new());
    }

    #[test]
    fn a_soft_dependency_wraps_the_module_and_each_it_needs() {
        // A needed module's own soft dependency around it, before the
        // module that needs it.
        let around = tree("softdep fat pre: crc16 post: mbcache\n", "");
        assert_eq!(order(&around, "vfat"), ["crc16", "fat", "mbcache", "vfat"]);
        // After the module, each placed one with all it needs.
        let after = tree("softdep vfat post: jbd2 crc16\n", "");
        assert_eq!(
            order(&after, "vfat"),
            [
                "fat",
                "vfat",
                "crc32c_intel",
                "crc32c_generic",
                "jbd2",
                "crc16"
            ]
        );
        // A name nothing answers to is passed over; one already listed is
        // listed once; the module itself placed before itself, never.
        let odd = tree("softdep vfat pre: nonexistent crc16 fat vfat\n", "");
        assert_eq!(order(&odd, "vfat"), ["fat", "crc16", "vfat"]);
        // A pattern.
        let pattern = tree("softdep vf* pre: crc16\n", "");
        assert_eq!(order(&pattern, "vfat"), ["fat", "crc16", "vfat"]);
    }

    /// Verifies: C-DEPTH-1. Technique: a chain longer than a small stack
    /// holds of any recursion. Oracle: kmod's order -- each module's soft
    /// dependency placed before it, so the chain loads from its far end --
    /// taken from the walk's own stack: a chain of 4,096 modules, each
    /// placing the next before it, is walked on a thread of 32 KiB, where a
    /// recursion of two frames a module -- 8 bytes a frame at the least,
    /// its return address -- would need 64 KiB.
    #[test]
    fn a_chain_of_soft_dependencies_is_walked_without_the_thread_s_stack() {
        const LONG: usize = 4096;
        const STACK: usize = 32 << 10;
        let mut lines = String::new();
        let mut softdeps = String::new();
        for at in 0..LONG {
            writeln!(lines, "kernel/m{at}.ko:").expect("a line written");
            if at + 1 < LONG {
                writeln!(softdeps, "softdep m{at} pre: m{}", at + 1).expect("a line written");
            }
        }
        let chain = Tree::new(
            dependencies::read(&lines).expect("modules.dep"),
            soft::read(&softdeps).expect("modules.softdep"),
            aliases::read("").expect("modules.alias"),
            builtin::read("").expect("modules.builtin"),
        );
        let walked = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .stack_size(STACK)
                .spawn_scoped(scope, || order(&chain, "m0"))
                .expect("a thread of 32 KiB")
                .join()
                .expect("the walk ended on its thread")
        });
        assert_eq!(walked.len(), LONG);
        assert_eq!(walked.first().map(String::as_str), Some("m4095"));
        assert_eq!(walked.last().map(String::as_str), Some("m0"));
    }

    #[test]
    fn what_only_a_soft_dependency_places_is_not_required() {
        // kmod's `required`: the module and its modules.dep line; the
        // crc32c drivers ext4's soft dependency places, not -- each may
        // refuse a machine, and ext4 loads anyway.
        let tree = tree("", "");
        let ext4 = Name::new("ext4");
        let required: Vec<String> = tree
            .load_order(&ext4)
            .into_iter()
            .filter(|file| tree.requires(&ext4, file))
            .map(|file| file.name().to_string())
            .collect();
        assert_eq!(required, ["jbd2", "mbcache", "crc16", "ext4"]);
        // A module the tree has no file of requires nothing.
        let crc16 = tree.load_order(&Name::new("crc16"));
        assert!(!tree.requires(&Name::new("nothing"), crc16[0]));
    }

    #[test]
    fn a_name_resolves_to_its_module_or_every_module_an_alias_names() {
        let tree = tree("", "");
        let resolved = |name: &str| -> Vec<String> {
            tree.resolve(name)
                .iter()
                .map(|module| module.name().to_string())
                .collect()
        };
        assert_eq!(resolved("dm-verity"), Vec::<String>::new());
        assert_eq!(resolved("ehci-pci"), ["ehci_pci"]);
        assert_eq!(
            resolved("crypto-crc32c"),
            ["crc32c_intel", "crc32c_generic"]
        );
        assert_eq!(resolved("fs-vfat"), ["vfat"]);
        // Built in: there, and nothing to load.
        assert_eq!(resolved("crypto-sha256"), Vec::<String>::new());
        assert!(tree.knows(&Name::new("sha256")));
        assert!(tree.knows(&Name::new("vfat")));
        assert!(!tree.knows(&Name::new("dm_verity")));
    }

    #[test]
    fn roots_carry_their_load_orders_and_no_weak_dependency() {
        let tree = tree("", "weakdep vfat ext4\n");
        let carried: Vec<String> = tree
            .carried([
                Name::new("vfat"),
                Name::new("uhci_hcd"),
                Name::new("missing"),
            ])
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(carried, ["ehci_hcd", "ehci_pci", "fat", "uhci_hcd", "vfat"]);
        assert!(tree.carried([]).is_empty());
    }

    #[test]
    fn a_restricted_tree_loads_its_modules_as_the_whole_tree_does() {
        let whole = tree("softdep fat pre: crc16\n", "weakdep vfat ext4\n");
        let names = whole.carried([Name::new("vfat")]);
        let restricted = whole.restricted(&names);
        for name in &names {
            assert_eq!(
                restricted.load_order(name),
                whole.load_order(name),
                "{name}"
            );
        }
        // And written and read back, it is the same tree: its soft
        // dependencies as an image writes them, and its weak one, which no
        // image writes, kept.
        let read_back = Tree::new(
            dependencies::read(&restricted.dependencies().written()).expect("modules.dep"),
            soft::read(&format!(
                "{}weakdep vfat ext4\n",
                restricted.soft().softdeps_written()
            ))
            .expect("modules.softdep"),
            aliases::read(&restricted.aliases().written()).expect("modules.alias"),
            builtin::Builtin::default(),
        );
        assert_eq!(read_back, restricted);
        let kept: BTreeSet<String> = restricted
            .dependencies()
            .modules()
            .map(|module| module.name().to_string())
            .collect();
        assert_eq!(
            kept,
            BTreeSet::from(["crc16".to_owned(), "fat".to_owned(), "vfat".to_owned()])
        );
        assert_eq!(
            restricted
                .soft()
                .weakdeps(&Name::new("vfat"))
                .collect::<Vec<_>>(),
            ["ext4"]
        );
    }
}
