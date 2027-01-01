// SPDX-License-Identifier: Apache-2.0

//! A kernel's modules as the derivations `kernel-dependency`, `softdep`,
//! `weakdep` and `firmware` of decision 0264's grammar draw them (roadmap
//! M15.71), from the one reader of the kernel's modules
//! (`atomos-kernel-modules`), whose tree and modules' `.modinfo` the caller
//! hands in, as this crate reads no file.
//!
//! Each module's file needs, by the interface `kmod` of each module's name:
//!
//! - every module its line of `modules.dep` names, hard (`requires`);
//! - every module its soft dependency places before or after it, soft
//!   (`wants`): each a module of the tree a name or an alias resolves to,
//!   as `modprobe` resolves it -- one built in, or none, is no file to
//!   want;
//! - every module it may ask for while it binds a device, observed
//!   (`observes`), resolved alike: modprobe loads none of them;
//! - every firmware file its `.modinfo` names, observed (`observes`), by
//!   the interface `firmware` of its name beneath the firmware directory:
//!   what the configuration's categories select is checked against these
//!   edges, and never selected by them (Q-466). An observation is a
//!   relation no order, no availability and no closure follows, so that no
//!   later walk can carry firmware no category selected by forgetting to
//!   leave an edge out.
//!
//! Who provides a module's or a firmware file's interface is the owners'
//! lists' to draw (`listed`), not this.

use std::collections::BTreeMap;

use atomos_graph::{Relation, Strength};
use atomos_kernel_modules::Name;
use atomos_kernel_modules::tree::Tree as ModuleTree;
use atomos_objects::{Invalid, ModuleName, TreePath, Unspelled};

use crate::node::{File, Interface, Node, Tree};
use crate::reason::{Derivation, Reason};
use crate::record::Builder;

atomos_error::error! {
    /// Why a kernel's modules are not drawn. The refusal names the place or
    /// the module it refused, which it holds as a field: the kernel tree's
    /// own, never a declaration's text.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Undrawn {
        /// A module's place below the directory makes no path of the tree.
        #[error("a module's place in the kernel's tree, {place:?}, makes no path of the tree")]
        Place {
            /// The place, as the tree names it.
            place: String,
            /// Why it is no path.
            #[source]
            cause: Unspelled,
        },
        /// A module the tree names is no kernel module's name: one the kernel
        /// would not load by it.
        #[error("the module {module:?} the kernel's tree names is no kernel module's name")]
        Module {
            /// The module, as the tree names it.
            module: String,
            /// Why it is no kernel module's name.
            #[source]
            cause: Invalid,
        },
    }
}

/// A kernel's module tree in a tree of files.
#[derive(Debug, Clone, Copy)]
pub struct KernelModules<'a> {
    /// The tree of files the modules are in.
    pub tree: &'a Tree,
    /// The kernel's module directory there, `/usr/lib/modules/<release>`.
    pub directory: &'a TreePath,
    /// What `depmod` says of the modules.
    pub modules: &'a ModuleTree,
    /// The firmware files each module names in its `.modinfo`, by module.
    pub firmware: &'a BTreeMap<Name, Vec<String>>,
}

impl KernelModules<'_> {
    /// Draws every module's edges into a builder, each with the nodes it
    /// joins, its evidence the file and the words that say it.
    ///
    /// # Errors
    ///
    /// [`Undrawn::Place`] for a module whose place below the directory makes
    /// no path of the tree; [`Undrawn::Module`] for a module whose name is no
    /// kernel module's, longer than the kernel's names or of a character
    /// outside them.
    pub fn draw(&self, builder: &mut Builder) -> Result<(), Undrawn> {
        let hard = Relation::Requires(Strength::Hard);
        let soft = Relation::Requires(Strength::Soft);
        for module in self.modules.dependencies().modules() {
            let place = format!("{}/{}", self.directory.text(), module.path);
            let file = Node::File(File {
                tree: self.tree.clone(),
                path: TreePath::read(&place).map_err(|cause| Undrawn::Place {
                    place: place.clone(),
                    cause,
                })?,
            });
            builder.node(file.clone());
            let mut edge = |relation, to: Interface, derivation, evidence: String| {
                let to = Node::Interface(to);
                builder.node(to.clone()).edge(
                    file.clone(),
                    relation,
                    to,
                    Reason {
                        derivation,
                        evidence,
                    },
                );
            };
            for need in &module.needs {
                edge(
                    hard,
                    kmod(&Name::of_path(need))?,
                    Derivation::KernelDependency,
                    "modules.dep".to_owned(),
                );
            }
            let name = module.name();
            if let Some(softdep) = self.modules.soft().softdep(&name) {
                for (mark, names) in [
                    ("pre:", &softdep.placement.pre),
                    ("post:", &softdep.placement.post),
                ] {
                    for written in names {
                        for wanted in self.modules.resolve(written) {
                            edge(
                                soft,
                                kmod(&wanted.name())?,
                                Derivation::Softdep,
                                format!("modules.softdep: {mark} {written}"),
                            );
                        }
                    }
                }
            }
            for written in self.modules.soft().weakdeps(&name) {
                for wanted in self.modules.resolve(written) {
                    edge(
                        Relation::Observes,
                        kmod(&wanted.name())?,
                        Derivation::Weakdep,
                        format!("modules.weakdep: {written}"),
                    );
                }
            }
            for firmware in self.firmware.get(&name).into_iter().flatten() {
                edge(
                    Relation::Observes,
                    Interface::Firmware(firmware.clone()),
                    Derivation::Firmware,
                    "modinfo".to_owned(),
                );
            }
        }
        Ok(())
    }
}

/// The interface of a module's name.
fn kmod(name: &Name) -> Result<Interface, Undrawn> {
    ModuleName::read(name.as_str())
        .map(Interface::KernelModule)
        .map_err(|cause| Undrawn::Module {
            module: name.as_str().to_owned(),
            cause,
        })
}
