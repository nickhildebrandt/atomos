// SPDX-License-Identifier: Apache-2.0

//! atomos's `SELinux` policy as a typed model: the part of the Common
//! Intermediate Language (CIL) atomos writes, each statement a value under
//! the reason it is in the policy, printed as one canonical CIL text and
//! read back from that text alone (D-20261229-2247; roadmap M4.311).
//!
//! What is to use it, block by block: the base (04-selinuxbase1) and each
//! program's description (07-selinuxmanifest1) will build values of the
//! model; the policy's build step (04-cilresolve, 05-cilbinary) will read
//! each program's text, its input, back and take the model to the kernel's
//! binary policy; `secilc` will compile the same text as the oracle
//! (04-cilresolve). None of them does yet. Pure: no input or output, no
//! clock.
//!
//! - **What an image's policy may not hold has no value.** No permissive
//!   type, boolean, tunable, `typeneveraudit`, `deny` or `dontaudit`
//!   (selinuxhardening §1-§3): the model has no variant for them, so no
//!   builder can write one and the reader refuses each by its keyword.
//! - **One value, one text.** [`Policy::text`] prints every value one way;
//!   [`Policy::read`] takes a text only if that print of what it read is
//!   the text, byte for byte, and refuses any other: at the first word
//!   CIL's lexer refuses, else at the first statement outside the model or
//!   its form, else at the first byte where the print differs.
//! - **Every statement says why it is there** (decision 0411, rule 3): its
//!   [`Reason`] -- an item of the base, or the field of a program's
//!   description -- is the comment line above it.
//! - **What CIL would refuse or read otherwise, the model cannot hold**:
//!   a name CIL reserves, a class of more permissions than an access
//!   vector's bits, a constraint's types written where CIL reads an
//!   operand, a statement declared twice in the whole policy
//!   ([`Policy::whole_text`] prints each once).
//! - **Names as CIL declares them**, checked once by [`Name::new`]; a
//!   policy atomos writes has no namespaces, blocks or macros: a Rust
//!   function is the macro.
//!
//! ```
//! use atomos_selinux_policy::{Access, Name, NameSet, Policy, Reason, Statement, Target};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut policy = Policy::new();
//! let reason = Reason::read("unbound: its state directory")?;
//! policy.insert(reason.clone(), Statement::Type(Name::new("unbound_t")?));
//! policy.insert(
//!     reason,
//!     Statement::Access {
//!         access: Access::Allow,
//!         source: Name::new("unbound_t")?,
//!         target: Target::Itself,
//!         class: Name::new("dir")?,
//!         permissions: NameSet::new([Name::new("search")?, Name::new("read")?])?,
//!     },
//! );
//! let text = policy.text();
//! assert_eq!(
//!     text,
//!     "; unbound: its state directory\n(type unbound_t)\n(allow unbound_t self (dir (read search)))\n"
//! );
//! assert_eq!(Policy::read(&text)?, policy);
//!
//! // A text written otherwise is refused where it differs.
//! let error = Policy::read("; unbound: its state directory\n(typepermissive unbound_t)\n")
//!     .expect_err("no permissive type");
//! assert_eq!(error.at.line(), 2);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod constraint;
mod model;
mod name;
mod read;
mod text;

pub use constraint::{
    Constraint, Expression, LevelPair, MOST_NESTING, Membership, Operand, Relation, Subject,
    Transition,
};
pub use model::{
    Access, Capability, Categories, Context, FileKind, Labelling, Level, Policy, Ports, Protocol,
    Range, Statement, Target,
};
pub use name::{
    FilePattern, FileSystemName, FileSystemPath, Invalid, LONGEST_NAME, MOST_PERMISSIONS, Name,
    NameList, NameSet, ObjectName, Permissions, Phrase, RESERVED, Reason,
};
pub use read::{Error, MOST_DEPTH, Refused, SYMBOL_PUNCTUATION};
pub use text::SETTINGS;
