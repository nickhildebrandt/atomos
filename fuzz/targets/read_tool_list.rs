// SPDX-License-Identifier: Apache-2.0

//! The list of the host's tools, `ci/tools.tsv`, as the CI's driver reads
//! it before every run and `cargo xtask setup` before it installs anything
//! (decision 0200): a row a line, each of five fields -- its kind, its
//! name, its version or `-`, the stages or roles that need it, why.
//! Whoever changes the checkout writes it. Whatever it is, it is refused by
//! its line, or every row says how it is installed and which stages or
//! roles need it, and the page written from it is written.
//!
//! Checksums: none.

use atomos_ci::tools::{page, read};

/// One run: read the input as the list, and write its page.
fn exercise(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    if let Ok(tools) = read(&text) {
        for tool in &tools {
            assert!(!tool.install().is_empty(), "{tool:?} says how it is had");
            assert!(
                !tool.stages.is_empty() || !tool.roles.is_empty(),
                "{tool:?} is needed by a stage or a role"
            );
        }
        let written = page(&tools);
        assert!(!written.is_empty());
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
