// SPDX-License-Identifier: Apache-2.0

//! The protocols the workspace generates from a schema: where each schema
//! is, where its Rust is written, and what it is generated with -- stated
//! once, for the generator (`cargo xtask build generated`) and the lint
//! stage's comparison alike.
//!
//! The C++ a schema generates ([`Output::cpp`](crate::Output::cpp)) is no
//! file of the workspace: no build of the workspace compiles it, and the
//! generator's own tests hold what it writes (`tests/golden/every-shape/`,
//! and `tests/golden/two-sides/` for a protocol of two roots). It is
//! generated where it is compiled, by the engine host's build of Chromium
//! under `crates/desktop/apps/web/web-engine/protocol/` (roadmap M22.701).

use crate::{Error, Options, generate};

/// A protocol generated from a schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocol {
    /// The name `cargo xtask build generated` runs its generator by.
    pub name: &'static str,
    /// The directory its Rust is written into, from the workspace's root.
    pub rust: &'static str,
    /// What it is generated with; its schema's path among them.
    pub options: Options<'static>,
}

/// The browser's seam protocol (roadmap M22.701).
pub const WEB: Protocol = Protocol {
    name: "web-protocol",
    rust: "crates/atomos-web-protocol/src/generated",
    options: Options {
        schema: "crates/atomos-web-protocol/protocol.cddl",
        descriptors: &["sealed-file", "socket"],
        confidential: &["password", "pin", "filled-value"],
        public: &["digest", "engine-version"],
        most_message: 65_536,
        roots: &["command", "event"],
    },
};

/// Every protocol the workspace generates.
pub const ALL: [Protocol; 1] = [WEB];

impl Protocol {
    /// The files of the workspace generated from `text`, its schema: each
    /// Rust file by its path from the workspace's root, in the order the
    /// generator writes them.
    ///
    /// # Errors
    ///
    /// What [`generate`] refuses.
    pub fn files(&self, text: &str) -> Result<Vec<(String, String)>, Error> {
        Ok(generate(text, &self.options)?
            .rust
            .into_iter()
            .map(|(name, code)| (format!("{}/{name}", self.rust), code))
            .collect())
    }
}
