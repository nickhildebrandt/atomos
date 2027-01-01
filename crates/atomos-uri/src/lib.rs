// SPDX-License-Identifier: MIT OR Apache-2.0

//! The one reader of URI references (RFC 3986) with their resolution
//! against a base (decision 0405 point 7) and their normal form, the one
//! reader of an authority and of a query, and the one percent-encoding of
//! atomos (RFC 3986 section 2.1) with the one `file` URI (RFC 8089) on it
//! (decision 0366); §5d rule 28.
//!
//! [`Reference`] reads a URI reference -- a URI, or a reference relative to
//! one -- strictly by the grammar of RFC 3986's appendix A: a byte outside
//! its component's characters, or a `%` not followed by two hexadecimal
//! digits, is refused at the byte it stands ([`Error`]), never passed
//! through, as the WHATWG URL parser passes it; what reads is written back
//! component by component (section 5.3), its scheme in lower case, and reads
//! as itself again. [`Reference::resolve`] resolves a reference against a
//! base as section 5.2 says, strictly: a `Location` a server answers with,
//! an address a document names relative to its own;
//! [`Reference::normalised`] writes it as section 6.2.2 normalises it, and
//! refuses a path whose meaning that would change; [`Reference::said`]
//! names it without what may be a secret. [`Written`] is a reference as a
//! person wrote it -- a field of a configuration -- read once, whose
//! `Display` and `Debug` are the form a refusal shows: no user
//! information, query or fragment, no text at all where it holds an `@`,
//! and a fault said without the text it stands in ([`Unquoted`]); its text
//! as written goes only to what sends to it.
//!
//! [`Authority`] reads `[ userinfo "@" ] host [ ":" port ]` -- a
//! reference's, an HTTP request's target and `Host` field, a `host:port` a
//! configuration names -- once for every reader: its [`Host`] an IPv6
//! address in brackets, an IPv4 address of four decimal numbers alone, or
//! a [`Name`] of labels ([`is_name_label`]) in lower case, so that a list
//! of hosts cannot be passed by another spelling of one; HTTP's own rules
//! (the scheme's port, `Host` against the target) are atomos-http's on
//! top. [`Query`] reads and writes a query's names and values.
//!
//! [`percent`] decodes bytes, refusing a `%` not followed by two
//! hexadecimal digits at the byte it stands, and encodes them over a set
//! the caller leaves bare; [`file`](mod@file) writes a path as GLib's
//! `g_filename_to_uri` writes it and reads a `file` URI strictly, handing
//! the caller its host to judge. Each format that percent-encodes -- a
//! proxy's credentials, a D-Bus address, a package URL, a Trash
//! information file, a terminal's working directory -- keeps its own rules
//! on top: which bytes it leaves bare, and what the decoded bytes may be.
//!
//! [`form`] reads the form encoding on that one decoder,
//! `application/x-www-form-urlencoded` -- an HTML form's body and a
//! request's query -- where alone a `+` is a space: strictly and within
//! its caller's limits, refusing at its byte what two readers in use read
//! differently, so that an inspection and the application behind it read
//! one form's fields alike.
//!
//! A leaf on nothing of this project, Apache-2.0, so that every program --
//! the one client, the build, the programs inside an image and the
//! desktop's GPL models -- reads one grammar and reaches one codec.
//!
//! ```
//! use std::path::Path;
//!
//! use atomos_uri::{Reference, file, form, percent};
//!
//! let base = Reference::read("http://a/b/c/d;p?q")?;
//! let location = Reference::read("../g?y#s")?;
//! assert_eq!(base.resolve(&location).map(|resolved| resolved.to_string()),
//!     Some("http://a/b/g?y#s".to_owned()));
//! assert_eq!(Reference::read("HTTP://a/%7e")?.to_string(), "http://a/%7e");
//! assert_eq!(Reference::read("http://a/%7").map_err(|error| error.offset), Err(9));
//! assert_eq!(
//!     Reference::read("http://[::1/").map_err(|error| error.to_string()),
//!     Err("the IPv6 literal has no closing `]`, at byte 11".to_owned()),
//! );
//!
//! let uri = file::write(Path::new("/home/ada/a=b c.txt"))?;
//! assert_eq!(uri, "file:///home/ada/a=b%20c.txt");
//! assert_eq!(file::write(Path::new("a.txt")), Err(file::NotAbsolute));
//! let read = file::read(&uri)?;
//! assert_eq!(read.host, file::Host::Local);
//! assert_eq!(read.path, Path::new("/home/ada/a=b c.txt"));
//!
//! assert_eq!(percent::read(b"p%40ss")?, b"p@ss");
//! assert_eq!(percent::read(b"100%"), Err(percent::Error { offset: 3 }));
//! assert_eq!(percent::write(b"a b/c", percent::UNRESERVED), "a%20b%2Fc");
//!
//! let limits = form::Limits { fields: 255, name: 256, value: 4096 };
//! let fields = form::read(b"q=1%2B1+is+2&q=", &limits)?;
//! assert_eq!((fields[0].name.as_str(), fields[0].value.as_str()), ("q", "1+1 is 2"));
//! assert_eq!(fields[1].value, "");
//! assert_eq!(form::read(b"a=1;b=2", &limits), Err(form::Error::Semicolon { offset: 3 }));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod authority;
mod error;
pub mod file;
pub mod form;
mod grammar;
pub mod percent;
mod query;
mod reference;
mod written;

pub use authority::{Authority, Host, Name, is_name_label};
pub use error::{Component, Error, Fault, Unquoted};
pub use query::Query;
pub use reference::{Parameters, Reference};
pub use written::Written;
