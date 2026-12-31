// SPDX-License-Identifier: Apache-2.0

//! The one matcher of inspection and validation (roadmap M5.254): what the
//! intrusion detection engine, the reverse proxy's inspection and the
//! schemas' patterns match with, so that a pattern means one thing wherever
//! atomos holds a text to it.
//!
//! - [`Literals`]: a set of thousands of byte strings, each matched in its
//!   case or in either ASCII case, found in one pass over a text -- every
//!   occurrence with where it ends, or each literal once -- and over a
//!   stream's segments one after another ([`Scan`]).
//! - [`Program`]: a regular expression compiled from the one program form,
//!   run by a lazy automaton with a cache of a fixed size that gives up
//!   into a Pike machine; neither backtracks, and every step either takes is
//!   granted by the caller ([`Steps`]); a search goes on across a stream's
//!   segments ([`Stream`]).
//! - [`held`]: the fast runner, regex-automata's lazy DFAs of a
//!   [`query`], forwards and backwards, for a person's own text held in
//!   memory alone -- never a stream, never a foreign pattern -- where it
//!   reads faster than the stepped runner (decision 0425 as amended
//!   2026-12-31, measurement 0587).
//! - The dialects, each read into the one program form ([`Expression`]):
//!   [`pcre`], as Suricata's and CRS's rules write it; [`query`], as a
//!   person types it into a find bar, a literal or regex's grammar with
//!   its case (decision 0453).
//!
//! ```
//! use atomos_patterns::{Limits, Program, Searched, pcre};
//!
//! let flags = pcre::Flags { caseless: true, ..pcre::Flags::default() };
//! let expression = pcre::read(br"^GET\s+/admin/[a-z]+\.php$", flags)?;
//! let program = Program::new(&expression, &Limits::default())?;
//! let mut cache = program.cache();
//! let mut steps = 10_000_u64;
//! let request = b"get /admin/login.php";
//! assert_eq!(
//!     program.leftmost(&mut cache, request, 0, &mut steps),
//!     Searched::Matched(request.len())
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

pub use crate::error::Error;
pub use crate::literals::{Case, Literal, Literals, Occurrence, Scan, Seen};
pub use crate::program::{Cache, Captures, Expression, Limits, Program, Searched, Stream};
pub use crate::steps::Steps;

pub mod held;
pub mod pcre;
pub mod query;

mod error;
mod literals;
mod program;
mod steps;
