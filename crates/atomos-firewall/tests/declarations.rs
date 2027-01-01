// SPDX-License-Identifier: Apache-2.0

//! Every declaration the firewall module builds compiled by the owner: the
//! files `data/firewall-declarations/<case>.json` of `atomos-modules`, which
//! its test
//! `firewall_declarations` holds to what each example machine's build and
//! each of the module's tests' machines lays (roadmap M21.57), each read as
//! the owner reads it at its start and its ruleset compiled into the
//! kernel's expressions, on an image whose accounts are those its rules
//! name (`meta skuid`).

use atomos_error::said;
use atomos_firewall::compile::{Machine, compile};

#[path = "common/declared.rs"]
mod declared;

/// Verifies: REQ-FIREWALL-206. Technique: scenario, every machine the
/// module's tests and examples build. Oracle: specification (the owner
/// compiles what it is given, or refuses it at its start).
/// Every declaration the firewall module builds reads as the owner reads
/// it, and its ruleset compiles, with the connection table's size known
/// and not: no rule of any is refused.
#[test]
fn every_ruleset_the_module_builds_compiles() {
    let mut refused = Vec::new();
    let mut rules = 0;
    for path in &declared::paths() {
        let written = declared::written(path);
        let table = written.table().expect("one table");
        let passwd = declared::passwd(&written);
        for entries in [None, Some(1_048_576)] {
            match compile(
                table,
                &Machine {
                    passwd: &passwd,
                    entries,
                },
            ) {
                Ok(compiled) => rules += compiled.rules.len(),
                Err(_) => {
                    // Each rule alone, so that every construct refused is
                    // said, not the first alone.
                    for (chain, rule) in table
                        .chains
                        .iter()
                        .flat_map(|chain| chain.rules.iter().map(move |rule| (chain, rule)))
                    {
                        let mut alone = table.clone();
                        for kept in &mut alone.chains {
                            kept.rules.clear();
                            if kept.name == chain.name {
                                kept.rules.push(rule.clone());
                            }
                        }
                        let machine = Machine {
                            passwd: &passwd,
                            entries,
                        };
                        if let Err(refusal) = compile(&alone, &machine) {
                            refused.push(format!(
                                "{}: {}: {}",
                                path.display(),
                                said(&refusal),
                                rule.text()
                            ));
                        }
                    }
                }
            }
        }
    }
    assert_eq!(refused, Vec::<String>::new(), "refused");
    assert!(rules > 0);
}
