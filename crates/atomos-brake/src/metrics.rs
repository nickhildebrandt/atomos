// SPDX-License-Identifier: Apache-2.0

//! The brake's whole evaluation as monitoring reads it: the `OpenMetrics`
//! text exposition (decision 0097) of every limit, every count, every
//! alert, every block, and every plan and release, each apart.
//!
//! Every class, scope and window is in every exposition, at nought where
//! nothing happened, so that a panel built on it never shows an empty
//! field; so is every administrator the executor trusts, and every other
//! actor the ledger holds. Whether a class is counted here at all is a
//! family of its own (`atomos_brake_enforced`): a class no executor built
//! counts yet reads as nought, never as quiet. The labels are the classes',
//! the scopes', the windows' and the outcomes' words, and the actors'
//! names, which are names of the project's.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::class::Class;
use crate::clock::Reading;
use crate::decision::counted;
use crate::ledger::{Ledger, Outcome, Record};
use crate::limits::{Limits, Scope, Window};

/// The exposition of `ledger` against `limits` as of `now`, every one of
/// `administrators` among the actors.
#[must_use]
pub fn exposition(
    ledger: &Ledger,
    limits: &Limits,
    now: &Reading,
    administrators: &[String],
) -> String {
    let mut text = String::new();
    limited(&mut text, limits);
    weighed(&mut text, ledger, limits, now, administrators);
    decided(&mut text, ledger);
    kept(&mut text, ledger, now);
    text.push_str("# EOF\n");
    text
}

/// Whether each class is counted, and its limits, per scope and window.
fn limited(text: &mut String, limits: &Limits) {
    family(
        text,
        "atomos_brake_enforced",
        "Whether an executor that counts the class is built: nought where none counts it yet.",
    );
    for class in Class::ALL {
        sample(
            text,
            "atomos_brake_enforced",
            &[("class", class.word())],
            u64::from(class.is_enforced()),
        );
    }
    family(
        text,
        "atomos_brake_limit",
        "The most of a class's acts one actor, or the project, makes in the window before the \
         next is blocked.",
    );
    for class in Class::ALL {
        for scope in Scope::ALL {
            for window in Window::ALL {
                sample(
                    text,
                    "atomos_brake_limit",
                    &[
                        ("class", class.word()),
                        ("scope", scope.word()),
                        ("window", window.word()),
                    ],
                    limits.of(class, scope).over(window),
                );
            }
        }
    }
}

/// What the acts weigh, all actors' and each one's, and how many stand at
/// half a limit or more.
fn weighed(
    text: &mut String,
    ledger: &Ledger,
    limits: &Limits,
    now: &Reading,
    administrators: &[String],
) {
    family(
        text,
        "atomos_brake_counted",
        "What the acts of a class done in the window weigh, all actors together.",
    );
    for class in Class::ALL {
        for window in Window::ALL {
            sample(
                text,
                "atomos_brake_counted",
                &[("class", class.word()), ("window", window.word())],
                counted(ledger, class, None, window, now),
            );
        }
    }
    let actors = actors(ledger, administrators);
    family(
        text,
        "atomos_brake_actor_counted",
        "What one actor's acts of a class done in the window weigh.",
    );
    for class in Class::ALL {
        for actor in &actors {
            for window in Window::ALL {
                sample(
                    text,
                    "atomos_brake_actor_counted",
                    &[
                        ("class", class.word()),
                        ("window", window.word()),
                        ("actor", actor),
                    ],
                    counted(ledger, class, Some(actor), window, now),
                );
            }
        }
    }
    family(
        text,
        "atomos_brake_alerting",
        "How many actors stand at half their limit of a class in the window or more.",
    );
    family(
        text,
        "atomos_brake_project_alerting",
        "Whether every actor's acts of a class together stand at half the project's limit in \
         the window or more.",
    );
    for class in Class::ALL {
        let [actor, project] = Scope::ALL.map(|scope| limits.of(class, scope));
        for window in Window::ALL {
            let alerting = actors
                .iter()
                .filter(|name| {
                    counted(ledger, class, Some(name), window, now) >= actor.alerting(window)
                })
                .count();
            let labels = [("class", class.word()), ("window", window.word())];
            sample(
                text,
                "atomos_brake_alerting",
                &labels,
                u64::try_from(alerting).unwrap_or(u64::MAX),
            );
            sample(
                text,
                "atomos_brake_project_alerting",
                &labels,
                u64::from(counted(ledger, class, None, window, now) >= project.alerting(window)),
            );
        }
    }
}

/// The decisions, by outcome -- plans and releases apart -- the statements
/// blocked and not approved since, and those executed past a limit and not
/// acknowledged since.
fn decided(text: &mut String, ledger: &Ledger) {
    family(
        text,
        "atomos_brake_decisions",
        "How many decisions of a class the ledger holds, by outcome.",
    );
    for class in Class::ALL {
        for outcome in Outcome::WORDS {
            let decisions = ledger
                .entries()
                .iter()
                .filter(|entry| {
                    matches!(&entry.record, Record::Act(acted)
                        if acted.class == class && acted.outcome.word() == outcome)
                })
                .count();
            sample(
                text,
                "atomos_brake_decisions",
                &[("class", class.word()), ("outcome", outcome)],
                u64::try_from(decisions).unwrap_or(u64::MAX),
            );
        }
    }
    family(
        text,
        "atomos_brake_blocked",
        "How many statements' acts of a class are blocked and not approved since.",
    );
    for class in Class::ALL {
        let statements: BTreeSet<[u8; 32]> = ledger
            .entries()
            .iter()
            .filter_map(|entry| entry.acted())
            .filter(|acted| acted.class == class)
            .map(|acted| acted.statement)
            .filter(|statement| {
                ledger
                    .decided(statement, class)
                    .is_some_and(Outcome::blocked)
            })
            .collect();
        sample(
            text,
            "atomos_brake_blocked",
            &[("class", class.word())],
            u64::try_from(statements.len()).unwrap_or(u64::MAX),
        );
    }
    family(
        text,
        "atomos_brake_unacknowledged",
        "How many statements' acts of a class an administrator of full rights made past a limit, \
         open until a second administrator acknowledges them.",
    );
    let open = ledger.unacknowledged();
    for class in Class::ALL {
        let statements: BTreeSet<[u8; 32]> = open
            .iter()
            .filter(|acted| acted.class == class)
            .map(|acted| acted.statement)
            .collect();
        sample(
            text,
            "atomos_brake_unacknowledged",
            &[("class", class.word())],
            u64::try_from(statements.len()).unwrap_or(u64::MAX),
        );
    }
}

/// The ledger's length, whether it is sound and anchored, and whether the
/// TPM's clock was read.
fn kept(text: &mut String, ledger: &Ledger, now: &Reading) {
    family(
        text,
        "atomos_brake_ledger_entries",
        "How many entries the executor's ledger has had.",
    );
    sample(text, "atomos_brake_ledger_entries", &[], ledger.length());
    family(
        text,
        "atomos_brake_ledger_sound",
        "Whether every count is known: nought while an epoch begun a day ago or less holds \
         every act.",
    );
    sample(
        text,
        "atomos_brake_ledger_sound",
        &[],
        u64::from(ledger.unsound(now).is_none()),
    );
    family(
        text,
        "atomos_brake_ledger_anchored",
        "Whether the ledger's length was ever anchored in a counter of the TPM.",
    );
    sample(
        text,
        "atomos_brake_ledger_anchored",
        &[],
        u64::from(ledger.anchor().is_some()),
    );
    family(
        text,
        "atomos_brake_clock_anchored",
        "Whether the TPM's clock was read: without it, an entry of an earlier boot leaves a \
         window only by a wall clock NTS set.",
    );
    sample(
        text,
        "atomos_brake_clock_anchored",
        &[],
        u64::from(now.tpm.is_some()),
    );
}

/// The actors to expose: `administrators`, and every actor the ledger
/// holds, by name, in order.
fn actors(ledger: &Ledger, administrators: &[String]) -> BTreeSet<String> {
    ledger
        .entries()
        .iter()
        .filter_map(|entry| match &entry.record {
            Record::Act(acted) => Some(acted.actor.clone()),
            _ => None,
        })
        .chain(administrators.iter().cloned())
        .collect()
}

/// A family's two lines: its type, a gauge, and what it is.
fn family(text: &mut String, name: &str, help: &str) {
    let _ = writeln!(text, "# TYPE {name} gauge\n# HELP {name} {help}");
}

/// One sample: the family, its labels and its value.
fn sample(text: &mut String, name: &str, labels: &[(&str, &str)], value: u64) {
    let labels: Vec<String> = labels
        .iter()
        .map(|(label, value)| format!("{label}=\"{value}\""))
        .collect();
    if labels.is_empty() {
        let _ = writeln!(text, "{name} {value}");
    } else {
        let _ = writeln!(text, "{name}{{{}}} {value}", labels.join(","));
    }
}

#[cfg(test)]
mod tests {
    use super::exposition;
    use crate::class::Class;
    use crate::clock::{Boot, Reading};
    use crate::ledger::{Acted, Block, Ledger, Outcome, Record};
    use crate::limits::{Limits, Scope, Window};

    fn at(since: u64, tpm: bool) -> Reading {
        Reading {
            wall: 1_734_300_000_000,
            synchronised: true,
            boot: Some(Boot { id: [7; 16], since }),
            tpm: tpm.then_some(since),
        }
    }

    fn record(ledger: &mut Ledger, actor: &str, statement: u8, outcome: Outcome) {
        ledger
            .append(
                at(0, true),
                Record::Act(Acted {
                    class: Class::AdministratorGrants,
                    actor: actor.to_owned(),
                    weight: 3,
                    objects: Vec::new(),
                    statement: [statement; 32],
                    outcome,
                }),
            )
            .expect("appended");
    }

    #[test]
    fn every_class_scope_window_and_administrator_is_exposed_where_nothing_happened() {
        let text = exposition(
            &Ledger::default(),
            &Limits::default(),
            &at(0, false),
            &["nick".to_owned()],
        );
        for class in Class::ALL {
            for window in Window::ALL {
                for family in [
                    "atomos_brake_counted",
                    "atomos_brake_alerting",
                    "atomos_brake_project_alerting",
                ] {
                    assert!(
                        text.contains(&format!(
                            "{family}{{class=\"{}\",window=\"{}\"}} ",
                            class.word(),
                            window.word()
                        )),
                        "{family} {class} {window:?}"
                    );
                }
                for scope in Scope::ALL {
                    assert!(text.contains(&format!(
                        "atomos_brake_limit{{class=\"{}\",scope=\"{}\",window=\"{}\"}} ",
                        class.word(),
                        scope.word(),
                        window.word()
                    )));
                }
                assert!(text.contains(&format!(
                    "atomos_brake_actor_counted{{class=\"{}\",window=\"{}\",actor=\"nick\"}} 0\n",
                    class.word(),
                    window.word()
                )));
            }
            for outcome in Outcome::WORDS {
                assert!(text.contains(&format!(
                    "atomos_brake_decisions{{class=\"{}\",outcome=\"{outcome}\"}} 0\n",
                    class.word()
                )));
            }
            for family in ["atomos_brake_blocked", "atomos_brake_unacknowledged"] {
                assert!(text.contains(&format!("{family}{{class=\"{}\"}} 0\n", class.word())));
            }
            assert!(text.contains(&format!(
                "atomos_brake_enforced{{class=\"{}\"}} {}\n",
                class.word(),
                u64::from(class.is_enforced())
            )));
        }
        for line in [
            "atomos_brake_enforced{class=\"publications\"} 1\n",
            "atomos_brake_enforced{class=\"deletions\"} 0\n",
            "atomos_brake_limit{class=\"backup_reductions\",scope=\"actor\",window=\"day\"} 3\n",
            "atomos_brake_limit{class=\"backup_reductions\",scope=\"project\",window=\"day\"} 6\n",
            "atomos_brake_ledger_entries 0\n",
            "atomos_brake_ledger_sound 1\n",
            "atomos_brake_ledger_anchored 0\n",
            "atomos_brake_clock_anchored 0\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
        assert!(text.ends_with("# EOF\n"));
        // Every family says its type and what it is.
        for name in text.lines().filter_map(|line| line.strip_prefix("# TYPE ")) {
            let family = name.strip_suffix(" gauge").expect("a gauge");
            assert!(text.contains(&format!("# HELP {family} ")), "{family}");
        }
    }

    #[test]
    fn counts_alerts_blocks_plans_and_releases_are_exposed_apart() {
        let mut ledger = Ledger::default();
        record(&mut ledger, "nick", 1, Outcome::Executed);
        record(&mut ledger, "anna", 2, Outcome::Blocked(Block::Consent));
        record(&mut ledger, "nick", 3, Outcome::Blocked(Block::Count));
        record(
            &mut ledger,
            "nick",
            3,
            Outcome::Released {
                by: vec!["anna".to_owned(), "nick".to_owned()],
            },
        );
        record(
            &mut ledger,
            "ben",
            4,
            Outcome::Planned {
                by: vec!["anna".to_owned(), "ben".to_owned()],
            },
        );
        // Past a limit by an administrator of full rights: 5 open, 6
        // acknowledged.
        record(&mut ledger, "ben", 5, Outcome::Exceeded);
        record(&mut ledger, "ben", 6, Outcome::Exceeded);
        ledger
            .append(
                at(0, true),
                Record::Acknowledged {
                    statement: [6; 32],
                    by: vec!["anna".to_owned()],
                },
            )
            .expect("appended");
        ledger
            .append(at(0, true), Record::Anchored { count: 2 })
            .expect("appended");
        let text = exposition(&ledger, &Limits::default(), &at(10, true), &[]);
        for line in [
            "atomos_brake_counted{class=\"administrator_grants\",window=\"hour\"} 15\n",
            "atomos_brake_actor_counted{class=\"administrator_grants\",window=\"hour\",actor=\"anna\"} 0\n",
            "atomos_brake_actor_counted{class=\"administrator_grants\",window=\"day\",actor=\"nick\"} 6\n",
            "atomos_brake_alerting{class=\"administrator_grants\",window=\"hour\"} 2\n",
            "atomos_brake_alerting{class=\"administrator_grants\",window=\"day\"} 2\n",
            "atomos_brake_project_alerting{class=\"administrator_grants\",window=\"hour\"} 1\n",
            "atomos_brake_decisions{class=\"administrator_grants\",outcome=\"executed\"} 1\n",
            "atomos_brake_decisions{class=\"administrator_grants\",outcome=\"released\"} 1\n",
            "atomos_brake_decisions{class=\"administrator_grants\",outcome=\"planned\"} 1\n",
            "atomos_brake_decisions{class=\"administrator_grants\",outcome=\"blocked\"} 2\n",
            "atomos_brake_decisions{class=\"administrator_grants\",outcome=\"exceeded\"} 2\n",
            "atomos_brake_blocked{class=\"administrator_grants\"} 1\n",
            "atomos_brake_unacknowledged{class=\"administrator_grants\"} 1\n",
            "atomos_brake_unacknowledged{class=\"publications\"} 0\n",
            "atomos_brake_ledger_entries 9\n",
            "atomos_brake_ledger_anchored 1\n",
            "atomos_brake_clock_anchored 1\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
        let unsound = exposition(
            &Ledger::anew(b"x", at(0, true)),
            &Limits::default(),
            &at(1, true),
            &[],
        );
        assert!(unsound.contains("atomos_brake_ledger_sound 0\n"));
    }
}
