// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-NETLINK-47, REQ-NETLINK-49. Technique: property. Oracle:
//! invariant.
//!
//! What the firewall's owner reads back of `nf_tables` (§7: every parser
//! boundary; roadmap M21.57): a datagram of the kernel's answer to the
//! dump of a table's chains, to the dump of its rules and to the dump of
//! its objects, as `atomos_netlink` frames and reads them -- each
//! message's `nfgenmsg` and its attributes, a rule's expressions nested in
//! their list, each expression's data nested in it.
//!
//! What reads is chains, rules and objects of a table and names the input
//! held, each rule's expressions said as nft says them, and every lookup's
//! set, jump's chain and object reference's name held in the input.
//!
//! Checksums: none.

use atomos_netlink::Requests;
use atomos_netlink::nftables::expressions::{Expression, Immediate, SetReference, Verdict};
use atomos_netlink::nftables::rules::{Dump, Listed, ReadChain, ReadObject};
use atomos_netlink::nftables::{TableFamily, TableName};

fn held(data: &[u8], bytes: &[u8]) -> bool {
    bytes.is_empty() || data.windows(bytes.len()).any(|window| window == bytes)
}

/// Whether every name `expression` says -- and those of the expressions
/// nested in it -- is held in `data`.
fn names_held(data: &[u8], expression: &Expression) -> bool {
    match expression {
        Expression::Lookup {
            set: SetReference::Named(name),
            ..
        }
        | Expression::Object { name, .. }
        | Expression::Immediate {
            data: Immediate::Verdict(Verdict::Jump(name) | Verdict::Goto(name)),
            ..
        } => held(data, name.as_bytes()),
        Expression::Dynamic {
            set, expressions, ..
        } => held(data, set.as_bytes()) && expressions.iter().all(|inner| names_held(data, inner)),
        _ => true,
    }
}

/// One run: read the input as a datagram of the answer to a socket's first
/// request, the dump of a table's chains, then of its rules, then of its
/// objects.
fn exercise(data: &[u8]) {
    let table = TableName {
        family: TableFamily::Inet,
        name: "atomos".to_owned(),
    };
    let mut answer = Requests::default()
        .framed(&Dump::chains(&table).expect("a name"), 0)
        .answer();
    let mut chains: Vec<ReadChain> = Vec::new();
    if answer.read(data, |chain| chains.push(chain)).is_ok() {
        for chain in &chains {
            match chain {
                ReadChain::Chain { table, chain, .. } => {
                    assert!(held(data, table.as_bytes()) && held(data, chain.name.as_bytes()));
                }
                ReadChain::Foreign { table, name } => {
                    assert!(held(data, table.as_bytes()) && held(data, name.as_bytes()));
                }
            }
        }
    }
    let mut answer = Requests::default()
        .framed(&Dump::rules(&table).expect("a name"), 0)
        .answer();
    let mut rules: Vec<Listed> = Vec::new();
    if answer.read(data, |rule| rules.push(rule)).is_ok() {
        for rule in &rules {
            assert!(held(data, rule.table.as_bytes()) && held(data, rule.chain.as_bytes()));
            for expression in &rule.expressions {
                assert!(names_held(data, expression), "{expression}");
                assert!(!expression.to_string().is_empty());
            }
        }
    }
    let mut answer = Requests::default()
        .framed(&Dump::objects(&table).expect("a name"), 0)
        .answer();
    let mut objects: Vec<ReadObject> = Vec::new();
    if answer.read(data, |object| objects.push(object)).is_ok() {
        for object in &objects {
            match object {
                ReadObject::Object { table, named } => {
                    assert!(held(data, table.as_bytes()) && held(data, named.name.as_bytes()));
                }
                ReadObject::Foreign { table, name, .. } => {
                    assert!(held(data, table.as_bytes()) && held(data, name.as_bytes()));
                }
            }
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
