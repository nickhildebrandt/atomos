// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-REPLICATION-11. Technique: property. Oracle: invariant.
//! A replicated volume's generation as a dataset's property and a copy's
//! list carry it (decision 0127, §7: every parser boundary). Whatever the
//! bytes are, the reader refuses them or reads a generation whose written
//! form is exactly the input -- never a crash -- and whose next home, where
//! there is one, is later and of the same site.
//!
//! Checksums: none.

use atomos_replication::generation::{self, MOST_IN_SITE};

/// One run: read the generation, and hold what is read to what it says.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(read) = generation::read(text) {
        assert_eq!(read.to_string(), text);
        let last_in_site = text
            .split_once('.')
            .is_some_and(|(_, in_site)| in_site == MOST_IN_SITE.to_string());
        assert_eq!(read.next_home().is_none(), last_in_site);
        if let Some(next) = read.next_home() {
            assert!(next > read && next.site() == read.site());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
