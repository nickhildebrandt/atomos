// SPDX-License-Identifier: Apache-2.0

//! A machine's table of who may sign in, as every way in reads it from the
//! image (D-20261229-2201-2; decision 0367's form; §7: every parser
//! boundary). Whatever the bytes are, the reader refuses them or reads a
//! table the writer writes again, which reads back the same -- never a
//! crash -- and the one judgement answers any person of it with one ground
//! that admits or refuses.
//!
//! Checksums: none.

use atomos_access::sign_in::{Person, Table, may_sign_in};
use atomos_vault::administrator::rights::Held;

/// One run: read the table, write it again, and judge a person of it.
fn exercise(data: &[u8]) {
    let Ok(table) = Table::read(data) else {
        return;
    };
    let text = table.written().expect("a table read is written");
    assert!(Table::read(text.as_bytes()).is_ok_and(|again| again == table));
    // A member of the first group the table names, and of none.
    let first: Vec<String> = table
        .roles
        .iter()
        .flat_map(|role| role.groups.first())
        .take(1)
        .cloned()
        .collect();
    for memberships in [first.as_slice(), &[]] {
        let person = Person {
            account: "alice",
            memberships,
        };
        let ground = may_sign_in(&table, &person, &Held::default());
        assert_eq!(ground.verdict::<()>().reason(), ground.to_string());
        if !memberships.is_empty() {
            assert!(ground.admits());
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
