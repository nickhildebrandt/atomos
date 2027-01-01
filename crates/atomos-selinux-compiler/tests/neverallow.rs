// SPDX-License-Identifier: Apache-2.0

//! The neverallow check, partition by partition: what breaks a neverallow
//! and what does not, how a break names both rules by their reasons, and
//! that every break is named, not the first alone. Its verdicts are held to
//! `secilc`'s in `oracle.rs`, and to the sets' own algebra in
//! `properties.rs`.

#[path = "common/policies.rs"]
mod policies;

use atomos_selinux_compiler::{Expanded, Refusal, Violation};
use atomos_selinux_policy::{Access, Policy, Statement};

use policies::{name, reason, rule, set, with};

/// Every break of `policy`'s neverallows.
fn breaks(policy: &Policy) -> Vec<Violation> {
    let Err(refusals) = Expanded::new(policy) else {
        return Vec::new();
    };
    refusals
        .refusals()
        .iter()
        .map(|refusal| match refusal {
            Refusal::NeverAllowed(violation) => violation.clone(),
            other => panic!("{other}"),
        })
        .collect()
}

/// Four domains, all in `domain`, and a file type.
fn domains(more: impl IntoIterator<Item = Statement>) -> Policy {
    let mut statements = vec![
        Statement::TypeAttribute(name("domain")),
        Statement::Type(name("a_t")),
        Statement::Type(name("b_t")),
        Statement::Type(name("c_t")),
        Statement::Type(name("secret_t")),
        Statement::TypeAttributeSet {
            attribute: name("domain"),
            members: set(&["a_t", "b_t", "c_t", "kernel_t"]),
        },
    ];
    statements.extend(more);
    with("domains", statements)
}

/// Verifies: M4.329. Technique: partition -- another class, another
/// permission, another target, a source outside, an `auditallow`: none
/// breaks it. Oracle: specification (libsepol's `check_assertions`).
#[test]
fn a_grant_of_another_class_permission_or_pair_breaks_no_neverallow() {
    let policy = domains([
        Statement::Class {
            name: name("dir"),
            permissions: Some(
                atomos_selinux_policy::Permissions::new(policies::list(&["read", "write"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            ),
        },
        Statement::ClassOrder(policies::list(&["file", "dir", "lnk_file"])),
        rule(Access::NeverAllow, "a_t", "secret_t", "file", &["read"]),
        Statement::Class {
            name: name("lnk_file"),
            permissions: Some(
                atomos_selinux_policy::Permissions::new(policies::list(&["read"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            ),
        },
        rule(Access::NeverAllow, "domain", "self", "lnk_file", &["read"]),
        rule(Access::NeverAllow, "domain", "self", "dir", &["write"]),
        rule(Access::Allow, "a_t", "secret_t", "dir", &["read"]),
        rule(Access::Allow, "a_t", "secret_t", "file", &["write"]),
        rule(Access::Allow, "a_t", "b_t", "file", &["read"]),
        rule(Access::Allow, "b_t", "secret_t", "file", &["read"]),
        rule(Access::AuditAllow, "a_t", "secret_t", "file", &["read"]),
    ]);
    // The whole policy's own class order and the one above are two: take
    // the smallest's away.
    let ordered = policies::without_all(&policy, |statement| {
        *statement == Statement::ClassOrder(policies::list(&["file"]))
    });
    assert_eq!(breaks(&ordered), Vec::<Violation>::new());
}

/// Verifies: M4.329. Technique: partition -- one `allow` over an attribute
/// reaching three pairs, one of them on `self`. Oracle: specification.
#[test]
fn a_break_names_both_rules_the_permissions_and_every_pair() {
    let neverallow = rule(
        Access::NeverAllow,
        "domain",
        "secret_t",
        "file",
        &["read", "write"],
    );
    let allow = rule(
        Access::Allow,
        "domain",
        "secret_t",
        "file",
        &["read", "execute"],
    );
    let policy = domains([neverallow.clone(), allow.clone()]);
    let [violation] = &breaks(&policy)[..] else {
        panic!("one break");
    };
    assert_eq!(violation.neverallow.statement, neverallow);
    assert_eq!(violation.allow.statement, allow);
    assert_eq!(violation.permissions, [name("read")]);
    let pairs: Vec<(&str, &str)> = violation
        .pairs
        .iter()
        .map(|(source, target)| (source.text(), target.text()))
        .collect();
    assert_eq!(
        pairs,
        [
            ("a_t", "secret_t"),
            ("b_t", "secret_t"),
            ("c_t", "secret_t"),
            ("kernel_t", "secret_t")
        ]
    );
    assert_eq!(
        violation.to_string(),
        "the neverallow `(neverallow domain secret_t (file (read write)))` (for \"the base: \
         domains\") is broken by `(allow domain secret_t (file (execute read)))` (for \"the \
         base: domains\"): it grants read to a_t on secret_t and to 3 more pairs of types: \
         take the grant away, or give its domain a case the neverallow names"
    );
}

/// Verifies: M4.329. Technique: partition -- one neverallow, two `allow`
/// rules breaking it, one held for two reasons. Oracle: specification.
#[test]
fn every_grant_that_breaks_a_neverallow_is_named_with_every_reason_it_has() {
    let first = rule(Access::Allow, "a_t", "self", "file", &["write"]);
    let mut policy = domains([
        rule(Access::NeverAllow, "domain", "self", "file", &["write"]),
        first.clone(),
        rule(Access::Allow, "b_t", "b_t", "file", &["write"]),
    ]);
    policy.insert(reason("a second reason"), first);
    let broken = breaks(&policy);
    assert_eq!(broken.len(), 2, "{broken:#?}");
    assert_eq!(
        broken[0].allow.to_string(),
        "`(allow a_t self (file (write)))` (for \"the base: a second reason\" and \"the base: \
         domains\")"
    );
    assert!(
        broken[1]
            .to_string()
            .ends_with("it grants write to b_t on b_t: take the grant away, or give its domain a case the neverallow names")
    );
}
