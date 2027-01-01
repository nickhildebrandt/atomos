// SPDX-License-Identifier: Apache-2.0

//! Transitions held to one result a key: each table -- type transitions by
//! no name, by a name, range transitions -- and each way two transitions
//! meet, through an attribute or `self`; the refusal's sentence. `secilc`'s
//! verdicts on the same are held in `oracle.rs`.

#[path = "common/policies.rs"]
mod policies;

use atomos_selinux_compiler::{Expanded, Refusal};
use atomos_selinux_policy::{Categories, Statement};

use policies::{domains, name, range_transition, refusals, set, transition, two_categories, with};

/// Verifies: M4.329. Technique: partition -- two transitions meeting on
/// one pair through an attribute; on many pairs, said once at the first.
/// Oracle: specification (`__cil_insert_type_rule`).
#[test]
fn transitions_that_meet_through_an_attribute_are_refused_once() {
    let policy = with(
        "two results",
        domains().into_iter().chain([
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: set(&["sshd_t", "unbound_t"]),
            },
            transition("domain", "kernel_t", "file", None, "kernel_t"),
            transition("domain", "kernel_t", "file", None, "init_t"),
        ]),
    );
    let refusals = refusals(&policy);
    let [refusal] = refusals.refusals() else {
        panic!("more than one refusal: {}", atomos_error::said(&refusals));
    };
    assert_eq!(
        refusal.to_string(),
        "`(typetransition domain kernel_t file init_t)` (for \"the base: two results\") and \
         `(typetransition domain kernel_t file kernel_t)` (for \"the base: two results\") give \
         `init_t` on `kernel_t` for the class `file` different types: keep one of them"
    );
}

/// Verifies: M4.329. Technique: partition -- by a name on `self` against
/// the same name on the type; another name; no name. Oracle:
/// specification (`__cil_typetransition_to_avtab_helper`).
#[test]
fn transitions_by_name_meet_only_by_one_name() {
    let apart = with(
        "names apart",
        domains().into_iter().chain([
            transition("init_t", "self", "file", None, "sshd_t"),
            transition("init_t", "self", "file", Some("run"), "unbound_t"),
            transition("domain", "init_t", "file", Some("lock"), "init_t"),
        ]),
    );
    assert!(Expanded::new(&apart).is_ok());
    let met = with(
        "one name",
        domains().into_iter().chain([
            transition("init_t", "self", "file", Some("run"), "sshd_t"),
            transition("domain", "init_t", "file", Some("run"), "unbound_t"),
        ]),
    );
    let said: Vec<String> = refusals(&met)
        .refusals()
        .iter()
        .map(Refusal::to_string)
        .collect();
    assert_eq!(
        said,
        [
            "`(typetransition domain init_t file \"run\" unbound_t)` (for \"the base: one \
             name\") and `(typetransition init_t self file \"run\" sshd_t)` (for \"the base: one \
             name\") give `init_t` on `init_t` for the class `file` by the name \"run\" different \
             types: keep one of them"
        ]
    );
}

/// Verifies: M4.329. Technique: partition -- two ranges of one key, equal
/// as levels and not; a range transition beside a type transition of its
/// key. Oracle: specification (`__cil_rangetransition_to_policydb`,
/// `mls_range_eq`).
#[test]
fn range_transitions_meet_by_their_levels() {
    let both = Categories::Each(set(&["c0", "c1"]));
    let run = Categories::Run {
        first: name("c0"),
        last: name("c1"),
    };
    let equal = two_categories(
        true,
        [
            range_transition("kernel_t", Some(both.clone())),
            range_transition("kernel_t", Some(run)),
            transition("kernel_t", "kernel_t", "file", None, "kernel_t"),
        ],
    );
    assert!(Expanded::new(&equal).is_ok());
    let unequal = two_categories(
        true,
        [
            range_transition("kernel_t", Some(both)),
            range_transition("kernel_t", Some(Categories::Each(set(&["c1"])))),
        ],
    );
    let refusals = refusals(&unequal);
    let [refusal] = refusals.refusals() else {
        panic!("more than one refusal: {}", atomos_error::said(&refusals));
    };
    assert!(
        matches!(
            refusal,
            Refusal::Conflicting {
                range: true,
                object: None,
                ..
            }
        ),
        "{refusal}"
    );
    assert!(
        refusal.to_string().ends_with(
            "give `kernel_t` on `kernel_t` for the class `file` different ranges: keep one of them"
        ),
        "{refusal}"
    );
}
