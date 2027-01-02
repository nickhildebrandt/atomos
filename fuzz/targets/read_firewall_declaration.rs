// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FIREWALL-229. Technique: property. Oracle: invariant.
//!
//! What the packet filter's owner reads of the build (§7: every parser
//! boundary; roadmap M21.59, `read_firewall_declaration`): the
//! declaration's file, raw -- the ruleset whole and who writes which set
//! (roadmap M21.57) -- read by its one reader, then made the owner's
//! declaration against an image's accounts.
//!
//! What reads is within the form's bounds and is written and read back as
//! itself; what is declared names each set once, root among no set's
//! writers, and a set with writers bounded and neither dynamic, constant
//! nor of ranges.
//!
//! Checksums: none.

use atomos_firewall::file;
use atomos_firewall_interface::file::{LONGEST, MOST_SETS, MOST_WRITERS};

/// An image's accounts: root, and two of programs.
const PASSWD: &str = "root:x:0:0::/root:/bin/sh\n\
                      atomos-link-agent:x:990:990::/:/usr/sbin/nologin\n\
                      atomos-node:x:991:991::/:/usr/sbin/nologin\n";

/// One run: the input as the declaration's file.
fn exercise(data: &[u8]) {
    let Ok(written) = atomos_firewall_interface::file::read(data) else {
        return;
    };
    assert!(data.len() <= LONGEST);
    let Ok(table) = written.table() else {
        panic!("a declaration read holds one table");
    };
    assert!(table.sets.len() <= MOST_SETS);
    assert!(
        written
            .writers
            .iter()
            .all(|writers| writers.accounts.len() <= MOST_WRITERS)
    );
    assert_eq!(
        atomos_firewall_interface::file::read(written.json().as_bytes()),
        Ok(written.clone())
    );
    let Ok((declaration, _)) = file::declaration(&written, PASSWD) else {
        return;
    };
    assert_eq!(declaration.sets().count(), table.sets.len());
    for declared in declaration.sets() {
        assert!(!declared.writers.contains(&0));
        if !declared.writers.is_empty() {
            let flags = declared.set.flags;
            assert!(!(flags.dynamic || flags.constant || flags.interval));
            assert!(declared.set.size.is_some_and(|size| size > 0));
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
