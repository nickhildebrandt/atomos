// SPDX-License-Identifier: Apache-2.0

//! atomos's `SELinux` policy compiler: what takes the typed policy model
//! (atomos-selinux-policy) to the policy an image carries
//! (D-20261229-2247; [decision 0451]; roadmap M4.329). Only the policy
//! module is to link it (simpler-r22-2), so that a change of the compiler
//! moves that step's key alone. Pure: no input or output, no clock.
//!
//! - **Names resolved as CIL resolves them.** The model holds each
//!   statement alone; what `secilc` refuses across statements -- a name no
//!   statement declares, or declares twice, a type attribute where a type
//!   must stand or a type where an attribute must, a permission its class lacks, a class of more permissions
//!   than an access vector's bits, a name its order leaves out, a user
//!   without its level, a context whose role or type its user or role may
//!   not hold, a level holding a category its sensitivity may not, a range
//!   whose high level does not dominate its low, a context outside its
//!   user's range -- is refused here, naming the statements by their reasons
//!   (decision 0411, rule 3).
//! - **Attributes expanded** to the types they hold, through the attributes
//!   they hold; attributes that hold one another round are refused, naming
//!   every member of the cycle.
//! - **Rules expanded** to access vectors, one source type, one target type
//!   and one class each, `self` to each source type as its own target.
//! - **One result a transition.** Two `typetransition`s that reach one
//!   source type, target type, class and object name and give different
//!   types, or two `rangetransition`s of one key and different ranges, are
//!   refused naming both, as CIL refuses them: the kernel's table holds one.
//! - **Every neverallow proven at build** over what the `allow` rules
//!   grant (selinuxhardening §3): a break refuses the policy, naming both
//!   rules by their reasons. The model has no `deny`, which could take a
//!   grant away before the check and hide a break: a grant stands as
//!   written.
//!
//! An [`Expanded`] is made only of a policy that passes all of it, and is
//! what the binary policy is to be written from (05-cilbinary). A caller
//! trusts a policy only through an [`Expanded`]: the model's reader
//! (`Policy::read`) judges each statement alone, and CONTRIBUTING §5d rule
//! 17 is met by the reader and this compiler together. `secilc`,
//! the oracle, compiles the model's print of the same policy and accepts
//! or refuses alike (docs/build/selinux-oracle.md).
//!
//! ```
//! use atomos_selinux_compiler::{Expanded, Refusal};
//! use atomos_selinux_policy::{Access, Name, NameSet, Policy, Reason, Statement, Target};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let name = |text| Name::new(text);
//! let reason = Reason::read("the base: the kernel")?;
//! let mut policy = Policy::new();
//! for statement in [
//!     Statement::Class {
//!         name: name("process")?,
//!         permissions: Some(atomos_selinux_policy::Permissions::new(
//!             atomos_selinux_policy::NameList::new([name("transition")?])?,
//!         )?),
//!     },
//!     Statement::ClassOrder(atomos_selinux_policy::NameList::new([name("process")?])?),
//!     Statement::Sid(name("kernel")?),
//!     Statement::SidOrder(atomos_selinux_policy::NameList::new([name("kernel")?])?),
//!     Statement::Type(name("kernel_t")?),
//!     Statement::Type(name("init_t")?),
//! ] {
//!     policy.insert(reason.clone(), statement);
//! }
//! let rule = |access, source| -> Result<Statement, Box<dyn std::error::Error>> {
//!     Ok(Statement::Access {
//!         access,
//!         source: name(source)?,
//!         target: Target::Named(name("kernel_t")?),
//!         class: name("process")?,
//!         permissions: NameSet::new([name("transition")?])?,
//!     })
//! };
//! policy.insert(Reason::read("the base: N5")?, rule(Access::NeverAllow, "init_t")?);
//! policy.insert(Reason::read("the base: the kernel")?, rule(Access::Allow, "kernel_t")?);
//! assert!(Expanded::new(&policy).is_ok());
//!
//! // A grant the neverallow forbids refuses the policy, naming both rules.
//! policy.insert(Reason::read("the base: a mistake")?, rule(Access::Allow, "init_t")?);
//! let refusals = Expanded::new(&policy).expect_err("the neverallow is broken");
//! let [Refusal::NeverAllowed(violation)] = refusals.refusals() else {
//!     panic!("one break: {refusals}");
//! };
//! assert_eq!(violation.allow.reasons, [Reason::read("the base: a mistake")?]);
//! assert_eq!(violation.neverallow.reasons, [Reason::read("the base: N5")?]);
//! # Ok(())
//! # }
//! ```
//!
//! [decision 0451]: ../../../docs/decisions/0451-selinux-is-atomos-s-mandatory-access-control.md

#![forbid(unsafe_code)]

mod expansion;
mod levels;
mod neverallow;
mod refusal;
mod resolution;
mod transitions;

pub use expansion::{Expanded, Permissions, Vector};
pub use refusal::{Order, Origin, Refusal, Refusals, Violation, Wanted};
