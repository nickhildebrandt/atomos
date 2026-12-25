// SPDX-License-Identifier: Apache-2.0

//! The one percent-encoding of atomos (RFC 3986 section 2.1) and the one
//! `file` URI (RFC 8089) on it (decision 0366, §5d rule 28).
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
//! A leaf on nothing of this project, Apache-2.0, so that the programs
//! inside an image, the build and the desktop's GPL models reach one
//! codec.
//!
//! ```
//! use std::path::Path;
//!
//! use atomos_uri::{file, percent};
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
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub mod file;
pub mod percent;
