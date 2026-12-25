// SPDX-License-Identifier: Apache-2.0

//! §11 and decision 0070: a crate let in by a licence exception goes no
//! further than where it was granted.
//!
//! cargo-deny's exception is a crate's, not its dependent's, so the fence
//! is `[bans] deny` with `wrappers`: every excepted crate denied but where
//! `atomos-manual-build`, which builds the manual, or another excepted
//! crate reaches it. This rule holds `deny.toml`'s two lists to each
//! other. The atomos Desktop's grant (decision 0103) is no exception of
//! this kind: a GPL crate's dependents are GPL crates wherever they are,
//! which the `deps` stage holds on what Cargo resolved.

use std::collections::{BTreeMap, BTreeSet};

use crate::manifests::toml_of;
use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-LICENCE-1";

/// cargo-deny's configuration.
const DENY: &str = "deny.toml";

/// The one crate the manual's toolchain may be reached through.
const MANUAL: &str = "atomos-manual-build";

/// The licences of the atomos Desktop's grant (decision 0103).
pub const DESKTOP_GRANT: [&str; 4] = [
    "GPL-3.0-or-later",
    "LGPL-3.0-or-later",
    "LGPL-3.0-only",
    "CC-BY-SA-3.0",
];

/// The strings of an array of `table` at `key`.
fn strings<'a>(table: &'a toml::Value, key: &str) -> Vec<&'a str> {
    table
        .get(key)
        .and_then(toml::Value::as_array)
        .map_or_else(Vec::new, |values| {
            values.iter().filter_map(toml::Value::as_str).collect()
        })
}

/// The entries of `[section] key`, an array of tables.
fn entries<'a>(config: &'a toml::Table, section: &str, key: &str) -> &'a [toml::Value] {
    config
        .get(section)
        .and_then(|section| section.get(key))
        .and_then(toml::Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Every fault of the fence in `config`.
fn faults(config: &toml::Table) -> Vec<String> {
    let excepted: BTreeSet<&str> = entries(config, "licenses", "exceptions")
        .iter()
        .filter(|entry| {
            !strings(entry, "allow")
                .iter()
                .all(|licence| DESKTOP_GRANT.contains(licence))
        })
        .filter_map(|entry| entry.get("crate").and_then(toml::Value::as_str))
        .collect();
    let fenced: BTreeMap<&str, Vec<&str>> = entries(config, "bans", "deny")
        .iter()
        .filter_map(|entry| {
            let name = entry.get("crate").and_then(toml::Value::as_str)?;
            Some((name, strings(entry, "wrappers")))
        })
        .collect();
    let mut faults = Vec::new();
    for crate_name in &excepted {
        match fenced.get(crate_name) {
            Some(wrappers) if !wrappers.is_empty() => {
                for wrapper in wrappers {
                    if *wrapper != MANUAL && !excepted.contains(wrapper) {
                        faults.push(format!(
                            "deny.toml: {crate_name} may be reached through {wrapper}, which is neither atomos-manual-build nor excepted itself"
                        ));
                    }
                }
            }
            _ => faults.push(format!(
                "deny.toml: {crate_name} is excepted from the licence policy and not fenced in: [bans] deny names it with no wrappers"
            )),
        }
    }
    faults
}

/// The rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let finding = |message: String| Finding {
        path: DENY.to_owned(),
        line: 0,
        column: 0,
        rule: ID,
        message,
    };
    match toml_of(tree, DENY, ID) {
        Ok(config) => faults(&config)
            .into_iter()
            .map(|fault| {
                finding(format!(
                    "{fault}: name the crate in [bans] deny, its wrappers atomos-manual-build or crates of the same exception (decision 0070)"
                ))
            })
            .collect(),
        Err(unread) => vec![unread],
    }
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "every crate excepted from the licence policy is fenced in to atomos-manual-build",
    verifies: &[],
    class: Class::Positive,
    set: Set::Deps,
    reach: Reach::Tree,
    places: &[DENY],
    check,
    breakers: Cases::of(&[
        Breaker {
            name: "an exception unfenced",
            files: &[(
                DENY,
                "[licenses]\nexceptions = [{ crate = \"mdbook-core\", allow = [\"MPL-2.0\"] }]\n[bans]\ndeny = []\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: DENY,
                line: 0,
                says: "is excepted from the licence policy and not fenced in",
            }]),
        },
        Breaker {
            name: "an exception fenced with no wrapper",
            files: &[(
                DENY,
                "[licenses]\nexceptions = [{ crate = \"mdbook-core\", allow = [\"MPL-2.0\"] }]\n[bans]\ndeny = [{ crate = \"mdbook-core\" }]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: DENY,
                line: 0,
                says: "is excepted from the licence policy and not fenced in",
            }]),
        },
        Breaker {
            name: "a shipped crate as a wrapper",
            files: &[(
                DENY,
                "[licenses]\nexceptions = [{ crate = \"mdbook-core\", allow = [\"MPL-2.0\"] }]\n[bans]\ndeny = [{ crate = \"mdbook-core\", wrappers = [\"atomos-manual-build\", \"atomos-cli\"] }]\n",
            )],
            links: &[],
            expects: Cases::of(&[Expected {
                path: DENY,
                line: 0,
                says: "through atomos-cli, which is neither atomos-manual-build nor excepted itself",
            }]),
        },
        Breaker {
            name: "no configuration to read",
            files: &[],
            links: &[],
            expects: Cases::of(&[Expected {
                path: DENY,
                line: 0,
                says: "deny.toml is not there",
            }]),
        },
    ]),
    passers: Cases::of(&[Case {
        name: "the manual's toolchain fenced in, the desktop's grant beside it",
        files: &[(
            DENY,
            "[licenses]\nexceptions = [\n  { crate = \"mdbook-core\", allow = [\"MPL-2.0\"] },\n  { crate = \"mdbook-html\", allow = [\"MPL-2.0\"] },\n  { crate = \"atomos-files\", allow = [\"GPL-3.0-or-later\"] },\n]\n[bans]\ndeny = [\n  { crate = \"mdbook-core\", wrappers = [\"mdbook-html\"] },\n  { crate = \"mdbook-html\", wrappers = [\"atomos-manual-build\"] },\n]\n",
        )],
        links: &[],
    }]),
};
