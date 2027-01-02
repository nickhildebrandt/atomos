// SPDX-License-Identifier: Apache-2.0

//! The declarations the firewall module builds -- the files
//! `data/firewall-declarations/<case>.json` of `atomos-modules`, which its
//! test `firewall_declarations` holds to what each example machine's build
//! and each of the module's tests' machines lays (roadmap M21.57) -- as the
//! tests of the compile and of the load read them, each with an image's
//! `/etc/passwd` that has the accounts it names.

use std::collections::BTreeSet;
use std::path::PathBuf;

use atomos_error::said;
use atomos_firewall_interface::file::{self, Written};
use atomos_ruleset::rules::{Field, Match, Table, Term, Values};

/// Every declaration's file, by its name's order.
pub(crate) fn paths() -> Vec<PathBuf> {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../atomos-modules/data/firewall-declarations");
    let mut paths: Vec<_> = std::fs::read_dir(&directory)
        .expect("the fixtures")
        .map(|entry| entry.expect("a fixture").path())
        .collect();
    paths.sort();
    assert!(paths.len() >= 20, "the fixtures: {paths:?}");
    paths
}

/// The declaration at `path`, read as the owner reads it at its start.
pub(crate) fn written(path: &std::path::Path) -> Written {
    let bytes = std::fs::read(path).expect("a fixture");
    file::read(&bytes).unwrap_or_else(|error| panic!("{}: {}", path.display(), said(&error)))
}

/// The accounts `table`'s rules name (`meta skuid`) and `written`'s
/// writers are.
fn accounts(written: &Written, table: &Table) -> BTreeSet<String> {
    let mut accounts = BTreeSet::new();
    for term in table
        .chains
        .iter()
        .flat_map(|chain| &chain.rules)
        .flat_map(|rule| &rule.terms)
    {
        if let Term::Match(Match::Field {
            field: Field::SocketUser,
            values: Values::Names(names),
            ..
        }) = term
        {
            accounts.extend(names.iter().cloned());
        }
    }
    for writers in &written.writers {
        accounts.extend(writers.accounts.iter().cloned());
    }
    accounts
}

/// An image's `/etc/passwd` with each account `written` names, numbered
/// from 900 on.
pub(crate) fn passwd(written: &Written) -> String {
    let table = written.table().expect("one table");
    accounts(written, table)
        .iter()
        .enumerate()
        .map(|(index, account)| format!("{account}:x:{}:{0}::/:/usr/sbin/nologin", 900 + index))
        .collect::<Vec<_>>()
        .join("\n")
}
