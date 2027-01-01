// SPDX-License-Identifier: Apache-2.0

//! Any bytes as atomos-revocation reads the register's table of standing,
//! `atomos-revocation-project` (§7: every parser boundary; decisions 0379
//! and 0415): what every program of a project's machine asks a chain to the
//! project's root by. Whatever the bytes hold, the reading ends in a table
//! or in a refusal at a byte within them, never in a panic; a table read is
//! written again as the very input, its one form: its rows with their
//! kinds, roles and keys, and its locked keys. Followed after a table made
//! of one subject, a table connected by its moment is taken whole, and any
//! other takes away and grants nothing; no locked key ever stands.
//!
//! Verifies: REQ-REVOCATION-12, REQ-REVOCATION-13, REQ-REVOCATION-33. Technique: fuzz.
//! Oracle: invariant, relation.
//!
//! Checksums: none: the table is the register's answers', written,
//! synced and renamed; it carries no checksum of its own.

use atomos_cryptography::tls::revocation::Moment;
use atomos_revocation::standing::{Kind, Public, Role, Row, Standing, Table};

/// One run.
fn exercise(data: &[u8]) {
    let Ok(table) = Table::read(data) else {
        return;
    };
    assert_eq!(
        table.write(),
        data,
        "a table read is written as it was read"
    );
    let first = [data.get(40).copied().unwrap_or_default(); 32];
    let earlier = Moment(table.moment().0 / 2);
    let one = Row {
        subject: first,
        kind: Kind::Device,
        role: Role::Endpoint,
        public: Public::Unnamed,
    };
    let mut held = Standing::new(Table::new(earlier, &[one], &[]).expect("one subject"));
    let before = held.holds(&first);
    let change = held.follow(table.clone());
    let read = Table::read(data).expect("the input reads again");
    if change.connected {
        assert!(change.waiting.is_empty());
        assert_eq!(held.moment(), read.moment());
    } else {
        assert!(!held.holds(&first) || before);
        assert_eq!(held.moment(), earlier);
    }
    for locked in read.locked() {
        assert!(!held.holds(&locked.digest), "a locked key never stands");
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
