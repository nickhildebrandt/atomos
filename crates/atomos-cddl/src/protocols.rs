// SPDX-License-Identifier: Apache-2.0

//! The protocols the workspace generates from a schema: where each schema
//! is, where its Rust and its C++ are written, and what it is generated
//! with -- stated once, for the generator (`cargo xtask build generated`) and the
//! lint stage's comparison alike.

use crate::{Error, Options, generate};

/// A protocol generated from a schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocol {
    /// The name `cargo xtask build generated` runs its generator by.
    pub name: &'static str,
    /// The directory its Rust is written into, from the workspace's root.
    pub rust: &'static str,
    /// The directory its C++ is written into, from the workspace's root.
    pub cpp: &'static str,
    /// What it is generated with; its schema's path among them.
    pub options: Options<'static>,
}

/// The browser's seam protocol (roadmap M22.701).
pub const WEB: Protocol = Protocol {
    name: "web-protocol",
    rust: "crates/atomos-web-protocol/src/generated",
    cpp: "engine/web/protocol",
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
    /// The files generated from `text`, its schema: each by its path from
    /// the workspace's root, in the order the generators write them.
    ///
    /// # Errors
    ///
    /// What [`generate`] refuses.
    pub fn files(&self, text: &str) -> Result<Vec<(String, String)>, Error> {
        let output = generate(text, &self.options)?;
        let rust = output
            .rust
            .into_iter()
            .map(|(name, code)| (format!("{}/{name}", self.rust), code));
        let cpp = output
            .cpp
            .into_iter()
            .map(|(name, code)| (format!("{}/{name}", self.cpp), code));
        Ok(rust.chain(cpp).collect())
    }
}
