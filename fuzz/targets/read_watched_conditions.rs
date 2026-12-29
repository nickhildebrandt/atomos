// SPDX-License-Identifier: Apache-2.0

//! The list of the conditions the upstream watch watches,
//! `ci/watched-conditions.tsv`, as it reads it at each run
//! (`atomos_ci::watch::conditions::read`; roadmap M24.85; §7: every parser
//! boundary): a file whoever commits to atomos writes.
//!
//! The reader answers or refuses, never panics, and stops. What it answers
//! names its sources so that each reads back as the source it names: an
//! entry, a search, a judged entry under its name and a bug, each as
//! itself. Seeds are the list as committed and a row out of its form.
//!
//! Checksums: none.

use atomos_ci::watch::conditions::{Source, read};

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(conditions) = read(text) else {
        return;
    };
    for condition in conditions {
        let named: Source = condition
            .source
            .name()
            .parse()
            .expect("a source's name reads back as a source");
        assert_eq!(condition.source, named, "a source named as another");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
