// SPDX-License-Identifier: Apache-2.0

//! The brake's whole evaluation as monitoring reads it: its metric
//! families (decision 0097), under its interface [`INTERFACE`], answered by
//! `io.systemd.Metrics` as every provider of atomos's answers
//! ([`atomos_metrics`], roadmap M7.2) -- every limit, every count, every
//! alert, every block, and every plan and release, each apart.
//!
//! Every class, scope and window is in every reading, at nought where
//! nothing happened, so that a panel built on it never shows an empty
//! field. Whether a class is counted here at all is a family of its own
//! (`Enforced`): a class no executor built counts yet reads as nought,
//! never as quiet. The fields are the classes', the scopes', the windows'
//! and the outcomes' words. No field names a person: how many actors stand
//! at half a limit is what an alarm needs (`Alerting`), and who they are is
//! the ledger's, the audit log's, and the journal's line that alerts. Every
//! family is a gauge: each value is the ledger's state as of the reading,
//! counted from it anew -- an act leaves a window as time passes, and the
//! ledger begins anew.

use std::collections::{BTreeMap, BTreeSet};

use atomos_metrics::name::{LabelName, MetricName};
use atomos_metrics::{Family, LabelSet, Number, Subject, label_name, metric_name};

use crate::class::Class;
use crate::clock::Reading;
use crate::decision::counted;
use crate::ledger::{Ledger, Outcome, Record};
use crate::limits::{Limits, Scope, Window};

/// The interface the brake's families are under, and its socket's name in
/// `/run/systemd/report/` ([`atomos_metrics::socket`]), where versions are
/// pushed and so the brake counts.
pub const INTERFACE: &str = atomos_namespace::reverse_domain!("Brake");

/// The label naming a class.
const CLASS: LabelName = label_name!("class");
/// The label naming a scope.
const SCOPE: LabelName = label_name!("scope");
/// The label naming a window.
const WINDOW: LabelName = label_name!("window");
/// The label naming an outcome.
const OUTCOME: LabelName = label_name!("outcome");

/// The families of `ledger` against `limits` as of `now`, every one of
/// `administrators` among the actors.
#[must_use]
pub fn families(
    ledger: &Ledger,
    limits: &Limits,
    now: &Reading,
    administrators: &[String],
) -> Vec<Family> {
    let mut families = Vec::new();
    limited(&mut families, limits);
    weighed(&mut families, ledger, limits, now, administrators);
    decided(&mut families, ledger);
    kept(&mut families, ledger, now);
    families
}

/// A gauge family of `name`, saying `description`, of `values`.
fn gauge(
    name: MetricName,
    description: &str,
    values: impl IntoIterator<Item = (LabelSet, Number)>,
) -> Family {
    Family::gauge(
        name,
        description,
        values
            .into_iter()
            .map(|(labels, value)| (Subject::from(labels), value))
            .collect::<BTreeMap<_, _>>(),
    )
}

/// A count as a value.
fn count(count: impl TryInto<u128>) -> Number {
    Number::whole(count.try_into().unwrap_or(u128::MAX))
}

/// The label set of a class and a window.
fn of(class: Class, window: Window) -> LabelSet {
    LabelSet::new()
        .with(CLASS, class.word())
        .with(WINDOW, window.word())
}

/// Every class with every window.
fn classes_and_windows() -> impl Iterator<Item = (Class, Window)> {
    Class::ALL
        .into_iter()
        .flat_map(|class| Window::ALL.into_iter().map(move |window| (class, window)))
}

/// Whether each class is counted, and its limits, per scope and window.
fn limited(families: &mut Vec<Family>, limits: &Limits) {
    families.push(gauge(
        metric_name!("Brake", "Enforced"),
        "Whether an executor that counts the class is built: nought where none counts it yet.",
        Class::ALL.into_iter().map(|class| {
            (
                LabelSet::new().with(CLASS, class.word()),
                Number::from(class.is_enforced()),
            )
        }),
    ));
    families.push(gauge(
        metric_name!("Brake", "Limit"),
        "The most of a class's acts one actor, or the project, makes in the window before the \
         next is blocked.",
        classes_and_windows().flat_map(|(class, window)| {
            Scope::ALL.into_iter().map(move |scope| {
                (
                    of(class, window).with(SCOPE, scope.word()),
                    count(limits.of(class, scope).over(window)),
                )
            })
        }),
    ));
}

/// What the acts weigh, all actors' and each one's, and how many stand at
/// half a limit or more.
fn weighed(
    families: &mut Vec<Family>,
    ledger: &Ledger,
    limits: &Limits,
    now: &Reading,
    administrators: &[String],
) {
    families.push(gauge(
        metric_name!("Brake", "Counted"),
        "What the acts of a class done in the window weigh, all actors together.",
        classes_and_windows().map(|(class, window)| {
            (
                of(class, window),
                count(counted(ledger, class, None, window, now)),
            )
        }),
    ));
    let actors = actors(ledger, administrators);
    families.push(gauge(
        metric_name!("Brake", "Alerting"),
        "How many actors stand at half their limit of a class in the window or more.",
        classes_and_windows().map(|(class, window)| {
            let actor = limits.of(class, Scope::Actor);
            let alerting = actors
                .iter()
                .filter(|name| {
                    counted(ledger, class, Some(name), window, now) >= actor.alerting(window)
                })
                .count();
            (of(class, window), count(alerting))
        }),
    ));
    families.push(gauge(
        metric_name!("Brake", "ProjectAlerting"),
        "Whether every actor's acts of a class together stand at half the project's limit in \
         the window or more.",
        classes_and_windows().map(|(class, window)| {
            let project = limits.of(class, Scope::Project);
            (
                of(class, window),
                Number::from(counted(ledger, class, None, window, now) >= project.alerting(window)),
            )
        }),
    ));
}

/// The decisions, by outcome -- plans and releases apart -- the statements
/// blocked and not approved since, and those executed past a limit and not
/// acknowledged since.
fn decided(families: &mut Vec<Family>, ledger: &Ledger) {
    families.push(gauge(
        metric_name!("Brake", "Decisions"),
        "How many decisions of a class the ledger holds, by outcome.",
        Class::ALL.into_iter().flat_map(|class| {
            Outcome::WORDS.into_iter().map(move |outcome| {
                let decisions = ledger
                    .entries()
                    .iter()
                    .filter(|entry| {
                        matches!(&entry.record, Record::Act(acted)
                            if acted.class == class && acted.outcome.word() == outcome)
                    })
                    .count();
                (
                    LabelSet::new()
                        .with(CLASS, class.word())
                        .with(OUTCOME, outcome),
                    count(decisions),
                )
            })
        }),
    ));
    families.push(gauge(
        metric_name!("Brake", "Blocked"),
        "How many statements' acts of a class are blocked and not approved since.",
        Class::ALL.into_iter().map(|class| {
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
            (
                LabelSet::new().with(CLASS, class.word()),
                count(statements.len()),
            )
        }),
    ));
    let open = ledger.unacknowledged();
    families.push(gauge(
        metric_name!("Brake", "Unacknowledged"),
        "How many statements' acts of a class an administrator of full rights made past a limit, \
         open until a second administrator acknowledges them.",
        Class::ALL.into_iter().map(|class| {
            let statements: BTreeSet<[u8; 32]> = open
                .iter()
                .filter(|acted| acted.class == class)
                .map(|acted| acted.statement)
                .collect();
            (
                LabelSet::new().with(CLASS, class.word()),
                count(statements.len()),
            )
        }),
    ));
}

/// The ledger's length, whether it is sound and anchored, and whether the
/// TPM's clock was read.
fn kept(families: &mut Vec<Family>, ledger: &Ledger, now: &Reading) {
    let alone = |value: Number| [(LabelSet::new(), value)];
    families.push(gauge(
        metric_name!("Brake", "LedgerEntries"),
        "How many leaves the executor's ledger has had, its padding among them.",
        alone(count(ledger.length())),
    ));
    families.push(gauge(
        metric_name!("Brake", "LedgerSound"),
        "Whether every count is known: nought while an epoch begun a day ago or less holds \
         every act.",
        alone(Number::from(ledger.unsound(now).is_none())),
    ));
    families.push(gauge(
        metric_name!("Brake", "LedgerAnchored"),
        "Whether the ledger's length was ever anchored in a counter of the TPM.",
        alone(Number::from(ledger.anchor().is_some())),
    ));
    families.push(gauge(
        metric_name!("Brake", "ClockAnchored"),
        "Whether the TPM's clock was read: without it, an entry of an earlier boot leaves a \
         window only by a wall clock NTS set.",
        alone(Number::from(now.tpm.is_some())),
    ));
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

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use atomos_metrics::{Family, Points};

    use super::{INTERFACE, families};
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

    /// The families as lines of the test's -- the family's own name, its
    /// fields, its value -- one a metric, to look for.
    fn in_lines(families: &[Family]) -> String {
        let mut text = String::new();
        for family in families {
            let Points::Gauge(values) = family.points() else {
                panic!("a gauge: {family:?}");
            };
            let name = family
                .name()
                .as_str()
                .strip_prefix(&format!("{INTERFACE}."))
                .expect("under the brake's interface");
            for (subject, value) in values {
                let fields: Vec<String> = subject
                    .labels
                    .iter()
                    .map(|(field, value)| format!("{}=\"{value}\"", field.as_str()))
                    .collect();
                let fields = if fields.is_empty() {
                    String::new()
                } else {
                    format!("{{{}}}", fields.join(","))
                };
                let value = value.integer().map_or_else(
                    || format!("{:?}", value.float().unwrap_or_default()),
                    |integer| integer.to_string(),
                );
                let _ = writeln!(text, "{name}{fields} {value}");
            }
        }
        text
    }

    #[test]
    fn every_class_scope_and_window_is_exposed_where_nothing_happened() {
        let exposed = families(
            &Ledger::default(),
            &Limits::default(),
            &at(0, false),
            &["nick".to_owned()],
        );
        let text = in_lines(&exposed);
        // The one reader reads it back as written, and no field names a
        // person.
        assert_eq!(
            atomos_metrics::record::read(INTERFACE, &atomos_metrics::record::written(&exposed))
                .map(|read| read.families)
                .ok(),
            Some(exposed)
        );
        assert!(!text.contains("nick"), "{text}");
        for class in Class::ALL {
            for window in Window::ALL {
                for family in ["Counted", "Alerting", "ProjectAlerting"] {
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
                        "Limit{{class=\"{}\",scope=\"{}\",window=\"{}\"}} ",
                        class.word(),
                        scope.word(),
                        window.word()
                    )));
                }
            }
            for outcome in Outcome::WORDS {
                assert!(text.contains(&format!(
                    "Decisions{{class=\"{}\",outcome=\"{outcome}\"}} 0\n",
                    class.word()
                )));
            }
            for family in ["Blocked", "Unacknowledged"] {
                assert!(text.contains(&format!("{family}{{class=\"{}\"}} 0\n", class.word())));
            }
            assert!(text.contains(&format!(
                "Enforced{{class=\"{}\"}} {}\n",
                class.word(),
                u64::from(class.is_enforced())
            )));
        }
        for line in [
            "Enforced{class=\"publications\"} 1\n",
            "Enforced{class=\"deletions\"} 1\n",
            "Enforced{class=\"backup_reductions\"} 0\n",
            "Limit{class=\"backup_reductions\",scope=\"actor\",window=\"day\"} 3\n",
            "Limit{class=\"backup_reductions\",scope=\"project\",window=\"day\"} 6\n",
            "LedgerEntries 0\n",
            "LedgerSound 1\n",
            "LedgerAnchored 0\n",
            "ClockAnchored 0\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
        // Every family says what it is.
        for family in &families(&Ledger::default(), &Limits::default(), &at(0, false), &[]) {
            assert_ne!(family.description(), "", "{family:?}");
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
        // As its log holds it, its last checkpoint anchored at 2.
        let ledger = Ledger::of_leaves(0, ledger.appended(), Some(2)).expect("it reads");
        let text = in_lines(&families(&ledger, &Limits::default(), &at(10, true), &[]));
        for line in [
            "Counted{class=\"administrator_grants\",window=\"hour\"} 15\n",
            "Alerting{class=\"administrator_grants\",window=\"hour\"} 2\n",
            "Alerting{class=\"administrator_grants\",window=\"day\"} 2\n",
            "ProjectAlerting{class=\"administrator_grants\",window=\"hour\"} 1\n",
            "Decisions{class=\"administrator_grants\",outcome=\"executed\"} 1\n",
            "Decisions{class=\"administrator_grants\",outcome=\"released\"} 1\n",
            "Decisions{class=\"administrator_grants\",outcome=\"planned\"} 1\n",
            "Decisions{class=\"administrator_grants\",outcome=\"blocked\"} 2\n",
            "Decisions{class=\"administrator_grants\",outcome=\"exceeded\"} 2\n",
            "Blocked{class=\"administrator_grants\"} 1\n",
            "Unacknowledged{class=\"administrator_grants\"} 1\n",
            "Unacknowledged{class=\"publications\"} 0\n",
            "LedgerEntries 8\n",
            "LedgerAnchored 1\n",
            "ClockAnchored 1\n",
        ] {
            assert!(text.contains(line), "{line}");
        }
        let unsound = in_lines(&families(
            &Ledger::anew(b"x", at(0, true)),
            &Limits::default(),
            &at(1, true),
            &[],
        ));
        assert!(unsound.contains("LedgerSound 0\n"));
    }
}
