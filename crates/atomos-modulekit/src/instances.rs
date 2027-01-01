// SPDX-License-Identifier: Apache-2.0

//! The modules of one machine, and why each is there (Q-464).
//!
//! A machine's configuration asks some modules for work; each of those may
//! need others on the same machine, which come with it -- "if one thing
//! needs another, it comes with it or neither goes" (the owner, 2026-12-22
//! 20:21). [`Instances`] is that set: the least set of modules that holds
//! what the configuration selects and is closed under the needs on one
//! machine, as [`crate::registry::Registry::instances`] computes it from
//! the registry's graph, each module with its [`Presence`]: selected, or
//! needed through a chain that `validate` shows.
//!
//! Removing a module another one needs is refused, naming the users
//! (Q-488): what needs it would otherwise lose it without a word.

use crate::module::ModuleId;
use crate::registry::Registry;

/// Why a module is on a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    /// Its configuration asks it for work.
    Selected,
    /// A selected module needs it on its machine: a shortest chain of needs,
    /// from that module to this one, both of them included.
    Needed {
        /// The chain, each module needing the next on its machine.
        chain: Vec<ModuleId>,
    },
}

impl Presence {
    /// A chain of needs in words: "networks needs networkmanager on its
    /// machine", "dashboard needs store, which needs disk, on its machine".
    #[must_use]
    pub fn said(chain: &[ModuleId]) -> String {
        let mut said = String::new();
        for (at, id) in chain.iter().enumerate() {
            said.push_str(match at {
                0 => "",
                1 => " needs ",
                _ => ", which needs ",
            });
            said.push_str(id.word());
        }
        if chain.len() > 2 {
            said.push(',');
        }
        said.push_str(" on its machine");
        said
    }
}

/// The modules of one machine, in the registry's order, each with why it is
/// there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instances {
    members: Vec<(ModuleId, Presence)>,
}

atomos_error::error! {
    /// Why a module cannot be taken off a machine.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Removal {
        /// Modules that stay need it on their machine (Q-488).
        #[error(
            "{module} cannot be removed: {} on this machine, and would lose it",
            users_of(*module, users)
        )]
        Needed {
            /// The module that was to go.
            module: ModuleId,
            /// The modules on the machine that need it, directly.
            users: Vec<ModuleId>,
        },
        /// It is not on the machine.
        #[error("{0} is not on this machine, so there is nothing to remove")]
        Absent(ModuleId),
    }
}

/// "a and b need m", in words.
fn users_of(module: ModuleId, users: &[ModuleId]) -> String {
    let names: Vec<&str> = users.iter().map(|id| id.word()).collect();
    let verb = if names.len() == 1 { "needs" } else { "need" };
    format!("{} {verb} {module}", names.join(" and "))
}

impl Instances {
    /// The set of these, already closed and in order: only the registry
    /// makes one.
    pub(crate) fn new(members: Vec<(ModuleId, Presence)>) -> Self {
        Self { members }
    }

    /// Every module of the machine with why it is there, in the registry's
    /// order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (ModuleId, &Presence)> {
        self.members.iter().map(|(id, presence)| (*id, presence))
    }

    /// Whether `id` is on the machine.
    #[must_use]
    pub fn contains(&self, id: ModuleId) -> bool {
        self.members.iter().any(|(member, _)| *member == id)
    }

    /// Why `id` is on the machine, if it is.
    #[must_use]
    pub fn presence(&self, id: ModuleId) -> Option<&Presence> {
        self.members
            .iter()
            .find(|(member, _)| *member == id)
            .map(|(_, presence)| presence)
    }

    /// The modules no configuration asked for, each with the chain of needs
    /// that brought it: what `validate` lists as pulled in.
    pub fn pulled(&self) -> impl Iterator<Item = (ModuleId, &[ModuleId])> {
        self.members
            .iter()
            .filter_map(|(id, presence)| match presence {
                Presence::Selected => None,
                Presence::Needed { chain } => Some((*id, chain.as_slice())),
            })
    }

    /// How many modules the machine has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Whether it has none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The machine without the selected module `id`: the closure of what
    /// stays selected, so that what only `id` needed goes with it.
    ///
    /// # Errors
    ///
    /// [`Removal::Needed`] where a module that stays needs `id` on its
    /// machine -- a selected one, or one a selected one needs -- naming
    /// each (Q-488); [`Removal::Absent`] where `id` is not on the machine.
    pub fn without(&self, registry: &Registry, id: ModuleId) -> Result<Self, Removal> {
        if !self.contains(id) {
            return Err(Removal::Absent(id));
        }
        let users: Vec<ModuleId> = registry
            .users(id)
            .into_iter()
            .filter(|&user| self.contains(user))
            .collect();
        if !users.is_empty() {
            return Err(Removal::Needed { module: id, users });
        }
        Ok(registry.instances(|member| {
            member != id && matches!(self.presence(member), Some(Presence::Selected))
        }))
    }
}
