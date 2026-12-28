// SPDX-License-Identifier: Apache-2.0

//! The one reader of URI references (RFC 3986), and their resolution
//! against a base (decision 0405 point 7, §5d rule 28).
//!
//! [`Reference`] reads a URI reference -- a URI, or a reference relative to
//! one -- strictly by the grammar of RFC 3986's appendix A: a byte outside
//! its component's characters, or a `%` not followed by two hexadecimal
//! digits, is refused at the byte it stands ([`Error`]), never passed
//! through, as the WHATWG URL parser passes it; what reads is written back
//! component by component (section 5.3), its scheme in lower case, and reads
//! as itself again. [`Reference::resolve`] resolves a reference against a
//! base as section 5.2 says, strictly: a `Location` a server answers with,
//! an address a document names relative to its own.
//!
//! A leaf on nothing of this project, Apache-2.0, so that every program --
//! the one client, the build, the desktop's GPL models -- reads one grammar.
//!
//! ```
//! use atomos_uri::Reference;
//!
//! let base = Reference::read("http://a/b/c/d;p?q")?;
//! let location = Reference::read("../g?y#s")?;
//! assert_eq!(base.resolve(&location).map(|resolved| resolved.to_string()),
//!     Some("http://a/b/g?y#s".to_owned()));
//! assert_eq!(Reference::read("HTTP://a/%7e")?.to_string(), "http://a/%7e");
//! assert_eq!(Reference::read("http://a/%7").map_err(|error| error.offset), Err(9));
//! # Ok::<(), atomos_uri::Error>(())
//! ```

#![forbid(unsafe_code)]

mod reference;

pub use reference::{Authority, Component, Error, Reference};
