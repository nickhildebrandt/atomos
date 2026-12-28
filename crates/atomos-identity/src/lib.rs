// SPDX-License-Identifier: Apache-2.0

//! atomos Identity's engine, with no input or output (decision 0388): the
//! directory of a project's persons, groups, devices and assignments of
//! roles -- the runtime data Identity owns (Q-356) -- and every act on it.
//!
//! - [`names`]: the names and texts a record carries, each a type whose
//!   constructor refuses what it may not hold, by the grammar every name
//!   the operator gives follows.
//! - [`records`]: the four kinds and the identifiers they are kept under.
//! - [`published`]: what the published configuration gives the directory --
//!   the role catalogue, and the names the project's images use for their
//!   accounts and groups and the users of the moment their services run as
//!   (each image's `accounts.passwd`, `accounts.group` and
//!   `accounts.dynamic`), which no person or group takes.
//! - [`act`]: the acts, each a value with its actor's slot, as the
//!   management API registers them and the ledger records them.
//! - [`decide`] and [`apply`]: one decision for each act, from the records
//!   and the act to every change it makes -- the references it ends among
//!   them, listed -- or a [`Refusal`] that names the rule it breaks.
//! - [`Store`]: what keeps the records; [`Memory`] keeps them in memory.
//! - [`administrators`]: how the project's administrator list and the
//!   directory meet -- every entry an active person, a membership a
//!   proposal until an administrator has signed it.
//!
//! ```
//! use atomos_identity::act::{Act, AddGroup, AddPerson, Operation};
//! use atomos_identity::published::{Catalogue, Published, SystemAccounts};
//! use atomos_identity::records::{
//!     Assignment, GroupIdentifier, Identifier, Membership, PersonIdentifier,
//! };
//! use atomos_identity::{Memory, Rule, apply, held_roles};
//!
//! let published = Published {
//!     catalogue: Catalogue::new(["household".parse().unwrap()]),
//!     accounts: SystemAccounts::new(["root", "daemon", "messagebus"]),
//! };
//! let mut directory = Memory::new(published);
//! let act = |operation| Act { actor: "an administrator", operation };
//!
//! let ada = PersonIdentifier(Identifier::new([1; 16]));
//! let family = GroupIdentifier(Identifier::new([2; 16]));
//! for operation in [
//!     Operation::AddPerson(AddPerson {
//!         person: ada,
//!         name: "ada".parse().unwrap(),
//!         display_name: "Ada Lovelace".parse().unwrap(),
//!         mail: None,
//!     }),
//!     Operation::AddGroup(AddGroup { group: family, name: "family".parse().unwrap() }),
//!     Operation::AddMember(Membership { group: family, person: ada }),
//!     Operation::AssignRole(Assignment { group: family, role: "household".parse().unwrap() }),
//! ] {
//!     apply(&mut directory, &act(operation)).unwrap();
//! }
//! let roles = held_roles(&directory, ada).unwrap().unwrap_or_default();
//! assert_eq!(roles.iter().map(|role| role.text()).collect::<Vec<_>>(), ["household"]);
//!
//! // A name an image uses for an account is no person's.
//! let refused = apply(
//!     &mut directory,
//!     &act(Operation::AddPerson(AddPerson {
//!         person: PersonIdentifier(Identifier::new([3; 16])),
//!         name: "messagebus".parse().unwrap(),
//!         display_name: "Message Bus".parse().unwrap(),
//!         mail: None,
//!     })),
//! )
//! .unwrap_err();
//! assert_eq!(refused.refusal().map(|refusal| refusal.rule), Some(Rule::SystemAccount));
//! ```

#![forbid(unsafe_code)]

pub mod act;
pub mod administrators;
mod directory;
mod memory;
pub mod names;
pub mod published;
pub mod records;
mod refusal;
mod store;

pub use directory::{apply, decide, held_roles};
pub use memory::Memory;
pub use refusal::{Error, Refusal, Rule};
pub use store::{Change, Decided, Finding, Holder, Outcome, Store};
