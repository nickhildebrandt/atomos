// SPDX-License-Identifier: GPL-2.0-only

//! The atomos Shell's calls of the system and of PCRE2 that no safe call of
//! std or nix makes: the one crate of the Shell that may hold `unsafe`
//! (D-20261223-0659; CONTRIBUTING §3 and §15.1, exception AS). Its module
//! `raw` is the one place it may be written, the lint lifted there once;
//! each use stands under a `// SAFETY:` comment naming the precondition it
//! relies on, a test holds that precondition, and the Shell's tests on a
//! build VM run the call. What comes here, and what stays, the coordinator
//! decides file by file after the Shell's blocks U1 to U4 (the
//! coordinator's ruling 6 of 2026-12-29, D-20261227-1526-33); the Shell's
//! crates link it as their blocks move their calls in.
//!
//! The crate is GPL-2.0-only, the Shell's licence, and links nothing of
//! atomos, nor does any crate of atomos link it (D-20261223-0532).
//!
//! Each block's calls are a module of their own, which says what holds
//! them; the line editor's are [`reader`]:
//!
//! ```
//! use atomos_aosh_sys::reader;
//!
//! let (pipe, _writer) = std::io::pipe()?;
//! let refused = reader::terminal_attributes(std::os::fd::AsRawFd::as_raw_fd(&pipe));
//! assert_eq!(refused.map_err(|error| error.raw_os_error()).err(), Some(Some(libc::ENOTTY)));
//! # Ok::<(), std::io::Error>(())
//! ```
//!
//! [`accounts`] walks the system's account database, which completing
//! `~name` asks for every account's name:
//!
//! ```
//! use std::ops::ControlFlow;
//!
//! let mut names = Vec::new();
//! atomos_aosh_sys::accounts::for_each_name(|name| {
//!     names.push(name.to_owned());
//!     ControlFlow::Continue(())
//! });
//! assert!(names.iter().any(|name| name == "root"));
//! ```
//!
//! What the Shell keeps of a parsed script while a part of it runs is a
//! [`Projection`]: the node, held together with the script that owns it.
//!
//! ```
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Projection;
//!
//! let script = Arc::new(vec!["echo a".to_owned(), "echo b".to_owned()]);
//! let second = Projection::new(script, |lines| lines[1].as_str());
//! assert_eq!(&*second, "echo b");
//! ```
//!
//! The owner's type and the target's type borrow nothing (both are
//! `'static`), so that a [`Brand`] takes only what was borrowed from the
//! value it was lent with, or a `'static` value; a reference from outside
//! is refused by the compiler:
//!
//! ```compile_fail,E0597
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Brand;
//!
//! let script = Arc::new(vec!["echo a".to_owned()]);
//! let elsewhere = "echo b".to_owned();
//! let _ = Brand::within(&script, |brand, _| brand.project(elsewhere.as_str()));
//! ```
//!
//! nor does a brand of one owner take what was borrowed from another,
//! though both are of one type:
//!
//! ```compile_fail,E0521
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Brand;
//!
//! let first = Arc::new(vec!["echo a".to_owned()]);
//! let second = Arc::new(vec!["echo b".to_owned()]);
//! let _ = Brand::within(&first, |outer, _| {
//!     Brand::within(&second, |_, lines| outer.project(lines[0].as_str()))
//! });
//! ```
//!
//! and a brand does not leave the closure it was lent to:
//!
//! ```compile_fail
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Brand;
//!
//! let script = Arc::new(vec!["echo a".to_owned()]);
//! let brand = Brand::within(&script, |brand, _| brand);
//! ```
//!
//! A selection hands back only what it borrowed from its argument:
//!
//! ```compile_fail,E0597
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Projection;
//!
//! let script = Arc::new(vec!["echo a".to_owned()]);
//! let elsewhere = "echo b".to_owned();
//! let _ = Projection::new(script, |_| elsewhere.as_str());
//! ```
//!
//! nor through a target type that borrows: `&'a &'y i32` would imply
//! `'y: 'a`, and the projection, mapped onto the `i32`, would read a local
//! of a function after it returned:
//!
//! ```compile_fail,E0597
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::Projection;
//!
//! fn escaped() -> Projection<(), i32> {
//!     let value = 7;
//!     let inner = &value;
//!     let outer = &inner;
//!     let projection = Projection::new(Arc::new(()), move |_| outer);
//!     projection.map(|target| *target)
//! }
//! ```
//!
//! and an owner type that borrows is refused too: one contravariant in
//! `'y` would give a brand `'y: 'b`, and the projection it made would then
//! be named with `'static`:
//!
//! ```compile_fail,E0521
//! use std::marker::PhantomData;
//! use std::sync::Arc;
//!
//! use atomos_aosh_sys::{Brand, Projection};
//!
//! struct Owner<'y>(PhantomData<fn(&'y ())>);
//!
//! fn escaped<'y>(value: &'y i32) -> Projection<Owner<'static>, i32> {
//!     let owner = Arc::new(Owner::<'y>(PhantomData));
//!     Brand::within(&owner, |brand, _| brand.project(value))
//! }
//! ```

#![deny(unsafe_code)]

pub mod accounts;
mod raw;
pub mod reader;

pub use raw::projection::{Brand, Projection};
