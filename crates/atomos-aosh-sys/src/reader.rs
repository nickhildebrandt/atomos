// SPDX-License-Identifier: GPL-2.0-only

//! The line editor's calls (the Shell's block M3): `read(2)` and the
//! terminal's settings and foreground group on a descriptor the reader
//! holds as a number, and the stack of the readers that are reading. Each
//! is safe to call; what holds it is said in the `raw` module beneath
//! (preconditions RD-1 to RD-4).
//!
//! ```
//! use atomos_aosh_sys::reader::ThreadStack;
//!
//! thread_local! {
//!     static READERS: &'static ThreadStack<String> = Box::leak(Box::new(ThreadStack::new()));
//! }
//! READERS.with(|readers| {
//!     readers.push(Box::new(String::from("the first reader")));
//!     assert_eq!(readers.top().map(|reader| reader.len()), Some(16));
//!     assert!(readers.pop().is_some());
//!     assert!(readers.is_empty());
//! });
//! ```

pub use crate::raw::reader::{
    ThreadStack, read, set_terminal_attributes, set_terminal_foreground, terminal_attributes,
};
