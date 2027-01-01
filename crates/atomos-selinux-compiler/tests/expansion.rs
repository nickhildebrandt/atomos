// SPDX-License-Identifier: Apache-2.0

//! The expansion, partition by partition: an attribute to its types
//! through the attributes it holds, a rule to its access vectors with and
//! without `self`, an `auditallow` beside an `allow`, and what each vector
//! keeps of the statements that state it.

#[path = "common/policies.rs"]
mod policies;

use std::collections::BTreeSet;

use atomos_selinux_compiler::{Expanded, Vector};
use atomos_selinux_policy::{Access, Statement};

use policies::{name, rule, set, whole, with};

/// `policy` expanded, or the test failing with why not.
fn expanded(policy: &atomos_selinux_policy::Policy) -> Expanded<'_> {
    Expanded::new(policy).unwrap_or_else(|refusals| panic!("{}", atomos_error::said(&refusals)))
}

/// The types `name` stands for in `expanded`, by their text.
fn types_of<'a>(expanded: &'a Expanded<'_>, kind: &str) -> Option<Vec<&'a str>> {
    expanded
        .types(&name(kind))
        .map(|types| types.iter().map(|kind| kind.text()).collect())
}

/// A vector by its words, and its permissions by theirs.
type Stated<'a> = ((Access, &'a str, &'a str, &'a str), Vec<&'a str>);

/// A vector, by the words of its parts: its access, class, source and
/// target.
fn words(vector: Vector<'_>) -> (Access, &str, &str, &str) {
    (
        vector.access,
        vector.class.text(),
        vector.source.text(),
        vector.target.text(),
    )
}

/// The attributes of a nest: `inner` holds two types, `outer` holds
/// `inner` and a third.
fn nested() -> Vec<Statement> {
    vec![
        Statement::Type(name("a_t")),
        Statement::Type(name("b_t")),
        Statement::Type(name("c_t")),
        Statement::TypeAttribute(name("inner")),
        Statement::TypeAttribute(name("outer")),
        Statement::TypeAttribute(name("empty")),
        Statement::TypeAttributeSet {
            attribute: name("inner"),
            members: set(&["a_t", "b_t"]),
        },
        Statement::TypeAttributeSet {
            attribute: name("outer"),
            members: set(&["inner", "c_t"]),
        },
    ]
}

/// Verifies: M4.329. Technique: partition -- a type, an attribute of
/// types, an attribute of an attribute, an attribute of none, a name of
/// neither. Oracle: specification (CIL's `typeattributeset`).
#[test]
fn an_attribute_stands_for_every_type_it_holds_through_the_attributes_it_holds() {
    let policy = with("a nest", nested());
    let expanded = expanded(&policy);
    assert_eq!(types_of(&expanded, "a_t"), Some(vec!["a_t"]));
    assert_eq!(types_of(&expanded, "inner"), Some(vec!["a_t", "b_t"]));
    assert_eq!(
        types_of(&expanded, "outer"),
        Some(vec!["a_t", "b_t", "c_t"])
    );
    assert_eq!(types_of(&expanded, "empty"), Some(vec![]));
    assert_eq!(types_of(&expanded, "system_r"), None);
    assert!(std::ptr::eq(expanded.policy(), &raw const policy));
}

/// Verifies: M4.329. Technique: partition -- named target, `self`, an
/// attribute on each side, an attribute of none. Oracle: specification
/// (CIL's expansion of `self`: each source type its own target).
#[test]
fn a_rule_is_expanded_to_a_vector_for_each_pair_of_types_it_reaches() {
    let mut statements = nested();
    statements.extend([
        rule(Access::Allow, "inner", "c_t", "file", &["read"]),
        rule(Access::Allow, "outer", "self", "file", &["write"]),
        rule(Access::Allow, "empty", "outer", "file", &["execute"]),
        rule(Access::AuditAllow, "a_t", "self", "file", &["write"]),
    ]);
    let policy = with("rules over a nest", statements);
    let expanded = expanded(&policy);
    let vectors: Vec<Stated<'_>> = expanded
        .vectors()
        .map(|(vector, permissions)| {
            (
                words(vector),
                permissions
                    .keys()
                    .map(|permission| permission.text())
                    .collect(),
            )
        })
        .collect();
    let allow =
        |source, target, permission| ((Access::Allow, "file", source, target), vec![permission]);
    assert_eq!(
        vectors,
        [
            allow("a_t", "a_t", "write"),
            allow("a_t", "c_t", "read"),
            allow("b_t", "b_t", "write"),
            allow("b_t", "c_t", "read"),
            allow("c_t", "c_t", "write"),
            allow("kernel_t", "kernel_t", "read"),
            ((Access::AuditAllow, "file", "a_t", "a_t"), vec!["write"]),
        ]
    );
}

/// Verifies: M4.329. Technique: partition -- one statement, two
/// statements stating one permission of one vector. Oracle: specification.
#[test]
fn a_vector_keeps_every_statement_that_states_each_permission() {
    let once = rule(
        Access::Allow,
        "kernel_t",
        "kernel_t",
        "file",
        &["read", "write"],
    );
    let policy = with("a second grant", [once.clone()]);
    let expanded = expanded(&policy);
    let vectors: Vec<_> = expanded.vectors().collect();
    let [(vector, granted)] = vectors[..] else {
        panic!("one vector: {vectors:?}");
    };
    assert_eq!(
        words(vector),
        (Access::Allow, "file", "kernel_t", "kernel_t")
    );
    let the_smallest = rule(Access::Allow, "kernel_t", "self", "file", &["read"]);
    let stated: Vec<(&str, BTreeSet<&Statement>)> = granted
        .iter()
        .map(|(permission, statements)| (permission.text(), statements.clone()))
        .collect();
    assert_eq!(
        stated,
        [
            ("read", BTreeSet::from([&once, &the_smallest])),
            ("write", BTreeSet::from([&once])),
        ]
    );
    assert!(Expanded::new(&whole()).is_ok());
}
