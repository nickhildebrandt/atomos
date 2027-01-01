// SPDX-License-Identifier: Apache-2.0

//! The compiler held to `secilc`, the oracle (D-20261229-2247; decision
//! 0005's pattern; CONTRIBUTING §5d rule 17): a policy of the model, printed
//! whole ([`Policy::whole_text`]), is compiled by `secilc` 3.12.2 in the
//! oracle's guest (docs/build/selinux-oracle.md), and atomos accepts it
//! where `secilc` does and refuses it where `secilc` does. Each case is a
//! model built here; its print is its golden, `tests/golden/oracle/<case>/
//! policy.cil`, which is the case directory handed to the guest; the
//! guest's answers are kept in `tests/fixtures/oracle/`: `readings.tsv`, a
//! row a case with `secilc`'s status and the SHA-256 of the text it was
//! handed, and each case's `messages`. No test calls `secilc`: a change of
//! a case moves its golden (`ATOMOS_BLESS=1`) and leaves the answer to the
//! text before, which fails here until the guest is asked again.
//!
//! One test a refusal of `secilc` the model can reach, its oracle
//! `secilc`'s verdict and its message; the cases it accepts, among them
//! every neverallow that holds; and the neverallow breakers of this block
//! (08-selinuxinvariants' fixtures N1-N15 join them when that block lands).
//!
//! [`Policy::whole_text`]: atomos_selinux_policy::Policy::whole_text

#[path = "common/policies.rs"]
mod policies;

use std::path::{Path, PathBuf};

use atomos_selinux_compiler::{Expanded, Order, Refusal, Wanted};
use atomos_selinux_policy::{
    Access, Categories, Constraint, FileKind, FilePattern, FileSystemName, Labelling, Level,
    Membership, ObjectName, Policy, Ports, Protocol, Statement, Subject, Target,
};

use policies::{
    class, context, domains, list, name, objects, range_transition, reason, rule, set, transition,
    two_categories, two_sensitivities, whole, with, without, without_all,
};

/// A file of the crate's tests, by its path below `tests/`.
fn kept(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join(path)
}

/// What `secilc` answered for one case: its exit status, the SHA-256 of
/// the text it was handed, and what it said.
struct Answer {
    status: String,
    handed: String,
    said: String,
}

/// The guest's answer for `case`.
fn answer(case: &str) -> Answer {
    let read = |path: &str| {
        std::fs::read_to_string(kept(path))
            .unwrap_or_else(|why| panic!("{path}: {}", atomos_error::said(&why)))
    };
    let readings = read("fixtures/oracle/readings.tsv");
    // The case, secilc's status, the policy's and file_contexts' SHA-256,
    // and the SHA-256 of the text it was handed.
    let row = readings
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .find(|row| row.first() == Some(&case))
        .unwrap_or_else(|| panic!("no reading of the case {case}: ask the guest"));
    let [_, status, _, _, handed] = row[..] else {
        panic!("a reading of five columns: {row:?}");
    };
    Answer {
        status: status.to_owned(),
        handed: handed.to_owned(),
        said: read(&format!("fixtures/oracle/{case}/messages")),
    }
}

/// `policy` printed whole as the golden of `case`, and `secilc`'s answer
/// to that very text; the answer, and atomos's verdict.
fn judged(case: &str, policy: &Policy) -> (Answer, Result<(), Vec<Refusal>>) {
    let text = policy.whole_text();
    atomos_testkit::golden::held(kept(&format!("golden/oracle/{case}/policy.cil")), &text);
    let answer = answer(case);
    let handed = atomos_hexadecimal::encode(atomos_cryptography::digest::content(text.as_bytes()));
    assert_eq!(
        answer.handed, handed,
        "the oracle answered another text than the case's print: ask the guest again"
    );
    let verdict = Expanded::new(policy)
        .map(|_| ())
        .map_err(|refusals| refusals.refusals().to_vec());
    (answer, verdict)
}

/// Both accept `policy`: `secilc` compiled it and said nothing of it.
fn accepted(case: &str, policy: &Policy) {
    let (answer, verdict) = judged(case, policy);
    assert_eq!(answer.status, "0", "secilc refused {case}: {}", answer.said);
    assert_eq!(answer.said, "", "secilc said something of {case}");
    if let Err(refusals) = verdict {
        panic!("atomos refused {case}, which secilc compiled: {refusals:#?}");
    }
}

/// Both refuse `policy`: `secilc` said `said`, and atomos's refusals are
/// the one `wanted` holds of.
fn refused(case: &str, policy: &Policy, said: &str, wanted: impl Fn(&Refusal) -> bool) {
    let (answer, verdict) = judged(case, policy);
    assert_ne!(answer.status, "0", "secilc compiled {case}");
    assert!(
        answer.said.contains(said),
        "secilc said otherwise of {case}: {}",
        answer.said
    );
    let refusals = verdict.err().unwrap_or_else(|| {
        panic!(
            "atomos compiled {case}, which secilc refused: {}",
            answer.said
        )
    });
    assert!(
        refusals.iter().any(&wanted),
        "atomos refused {case} for another reason: {refusals:#?}"
    );
}

/// `secilc` compiles `policy` and atomos refuses it, by a rule stricter
/// than CIL's on purpose; `wanted` holds of its refusal.
fn stricter(case: &str, policy: &Policy, wanted: impl Fn(&Refusal) -> bool) {
    let (answer, verdict) = judged(case, policy);
    assert_eq!(answer.status, "0", "secilc refused {case}: {}", answer.said);
    let refusals = verdict
        .err()
        .unwrap_or_else(|| panic!("atomos compiled {case}, which it is to refuse"));
    assert!(
        refusals.iter().any(&wanted),
        "atomos refused {case} for another reason: {refusals:#?}"
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference -- `secilc`
/// 3.12.2's verdict.
///
/// The smallest whole policy the tests build on compiles.
#[test]
fn the_smallest_whole_policy_compiles_in_both() {
    accepted("whole", &whole());
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Every statement of the model, each name resolved, compiles in both:
/// attributes of attributes, a common, `self` and named targets, an
/// `auditallow`, transitions, constraints and every labelling statement.
#[test]
fn a_policy_of_every_statement_compiles_in_both() {
    let constraint = Constraint::types(Subject::Target, Membership::Among, set(&["domain"]));
    let mut policy = without(&Statement::ClassOrder(list(&["file"])));
    for statement in [
        Statement::ClassOrder(list(&["file", "tcp_socket"])),
        objects("unbound_state_t"),
        Statement::Common {
            name: name("socket"),
            permissions: atomos_selinux_policy::Permissions::new(list(&["bind", "connect"]))
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
        },
        Statement::Class {
            name: name("tcp_socket"),
            permissions: None,
        },
        Statement::ClassCommon {
            class: name("tcp_socket"),
            common: name("socket"),
        },
        Statement::Type(name("unbound_t")),
        Statement::Type(name("unbound_state_t")),
        Statement::TypeAttribute(name("domain")),
        Statement::TypeAttribute(name("service")),
        Statement::TypeAttributeSet {
            attribute: name("service"),
            members: set(&["unbound_t"]),
        },
        Statement::TypeAttributeSet {
            attribute: name("domain"),
            members: set(&["service", "kernel_t"]),
        },
        Statement::RoleType {
            role: name("system_r"),
            kind: name("domain"),
        },
        rule(
            Access::Allow,
            "domain",
            "unbound_state_t",
            "file",
            &["read"],
        ),
        rule(Access::AuditAllow, "service", "self", "file", &["write"]),
        rule(
            Access::NeverAllow,
            "domain",
            "unbound_state_t",
            "file",
            &["execute"],
        ),
        rule(Access::Allow, "unbound_t", "self", "tcp_socket", &["bind"]),
        Statement::TypeTransition {
            source: name("unbound_t"),
            target: Target::Named(name("unbound_state_t")),
            class: name("file"),
            object: Some(
                ObjectName::new("root.key")
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            ),
            result: name("unbound_state_t"),
        },
        Statement::MlsConstrain {
            class: name("file"),
            permissions: set(&["write"]),
            constraint: constraint.clone(),
        },
        Statement::FileContext {
            pattern: FilePattern::new("/var/lib/unbound(/.*)?")
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            kind: FileKind::Any,
            context: context("system_u", "object_r", "unbound_state_t"),
        },
        Statement::FileSystemUse {
            labelling: Labelling::Attribute,
            file_system: FileSystemName::new("zfs")
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            context: context("system_u", "object_r", "unbound_state_t"),
        },
        Statement::PortContext {
            protocol: Protocol::Udp,
            ports: Ports::one(53),
            context: context("system_u", "object_r", "unbound_state_t"),
        },
    ] {
        policy.insert(reason("every statement"), statement);
    }
    accepted("every-statement", &policy);
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A neverallow holds where only an `auditallow` names what it forbids,
/// and where `self` forbids a type on itself and the grant is on another.
#[test]
fn a_neverallow_an_auditallow_or_another_target_does_not_break_holds_in_both() {
    let policy = with(
        "neverallows that hold",
        [
            Statement::Type(name("init_t")),
            rule(Access::AuditAllow, "init_t", "kernel_t", "file", &["write"]),
            rule(Access::NeverAllow, "init_t", "kernel_t", "file", &["write"]),
            rule(Access::Allow, "init_t", "kernel_t", "file", &["execute"]),
            rule(Access::NeverAllow, "init_t", "self", "file", &["execute"]),
        ],
    );
    accepted("neverallows-that-hold", &policy);
}

/// Verifies: M4.329. Technique: differential, breaker. Oracle: reference.
///
/// A grant to a type through the attributes of an attribute breaks a
/// neverallow over the outer attribute.
#[test]
fn a_grant_through_attributes_breaks_a_neverallow_in_both() {
    let policy = with(
        "a break through attributes",
        [
            Statement::Type(name("journald_t")),
            Statement::TypeAttribute(name("service")),
            Statement::TypeAttribute(name("domain")),
            Statement::TypeAttributeSet {
                attribute: name("service"),
                members: set(&["journald_t"]),
            },
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: set(&["service"]),
            },
            rule(Access::NeverAllow, "domain", "kernel_t", "file", &["write"]),
            rule(
                Access::Allow,
                "journald_t",
                "kernel_t",
                "file",
                &["read", "write"],
            ),
        ],
    );
    refused(
        "neverallow-attributes",
        &policy,
        "neverallow check failed",
        |refusal| {
            matches!(refusal, Refusal::NeverAllowed(violation)
            if violation.pairs == [(name("journald_t"), name("kernel_t"))]
                && violation.permissions == [name("write")])
        },
    );
}

/// Verifies: M4.329. Technique: differential, breaker. Oracle: reference.
///
/// An `allow` of an attribute on `self` breaks a neverallow of one of its
/// types on that type.
#[test]
fn a_grant_on_self_breaks_a_neverallow_on_the_type_itself_in_both() {
    let policy = with(
        "a break on self",
        [
            Statement::TypeAttribute(name("domain")),
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: set(&["kernel_t"]),
            },
            rule(Access::Allow, "domain", "self", "file", &["execute"]),
            rule(
                Access::NeverAllow,
                "kernel_t",
                "kernel_t",
                "file",
                &["execute"],
            ),
        ],
    );
    refused(
        "neverallow-allow-self",
        &policy,
        "neverallow check failed",
        |refusal| {
            matches!(refusal, Refusal::NeverAllowed(violation)
            if violation.pairs == [(name("kernel_t"), name("kernel_t"))])
        },
    );
}

/// Verifies: M4.329. Technique: differential, breaker. Oracle: reference.
///
/// A neverallow on `self` is broken by a grant of a type on itself.
#[test]
fn a_grant_of_a_type_on_itself_breaks_a_neverallow_on_self_in_both() {
    let policy = with(
        "a break of self",
        [rule(
            Access::NeverAllow,
            "kernel_t",
            "self",
            "file",
            &["read"],
        )],
    );
    refused(
        "neverallow-self",
        &policy,
        "neverallow check failed",
        |refusal| matches!(refusal, Refusal::NeverAllowed(_)),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A rule naming a type no statement declares.
#[test]
fn an_undeclared_type_is_refused_in_both() {
    let policy = with(
        "an undeclared type",
        [rule(
            Access::Allow,
            "kernel_t",
            "unbound_t",
            "file",
            &["read"],
        )],
    );
    refused("undeclared-type", &policy, "Failed to resolve", |refusal| {
        matches!(refusal, Refusal::Undeclared { name: undeclared, wanted: Wanted::TypeOrAttribute, .. }
            if *undeclared == name("unbound_t"))
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A rule naming a class no statement declares.
#[test]
fn an_undeclared_class_is_refused_in_both() {
    let policy = with(
        "an undeclared class",
        [rule(Access::Allow, "kernel_t", "self", "dir", &["read"])],
    );
    refused(
        "undeclared-class",
        &policy,
        "Failed to resolve",
        |refusal| {
            matches!(
                refusal,
                Refusal::Undeclared {
                    wanted: Wanted::Class,
                    ..
                }
            )
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A rule naming a permission its class does not have.
#[test]
fn a_permission_of_no_class_is_refused_in_both() {
    let policy = with(
        "a permission the class lacks",
        [rule(Access::Allow, "kernel_t", "self", "file", &["append"])],
    );
    refused(
        "permission-of-no-class",
        &policy,
        "Failed to resolve",
        |refusal| matches!(refusal, Refusal::NotOfClass { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// One name declared as a type and as a type attribute.
#[test]
fn a_type_declared_as_an_attribute_too_is_refused_in_both() {
    let policy = with(
        "a type that is an attribute too",
        [Statement::TypeAttribute(name("kernel_t"))],
    );
    refused("type-and-attribute", &policy, "Re-declaration", |refusal| {
        matches!(refusal, Refusal::Redeclared { .. })
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// One class declared twice with other permissions.
#[test]
fn a_class_declared_twice_is_refused_in_both() {
    let policy = with("a class twice", [class("file", &["read"])]);
    refused("class-twice", &policy, "Re-declaration", |refusal| {
        matches!(refusal, Refusal::Redeclared { .. })
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// An attribute named where a context's type must stand.
#[test]
fn an_attribute_as_a_context_s_type_is_refused_in_both() {
    let policy = with(
        "an attribute as a context's type",
        [
            Statement::TypeAttribute(name("domain")),
            Statement::PortContext {
                protocol: Protocol::Tcp,
                ports: Ports::one(22),
                context: context("system_u", "object_r", "domain"),
            },
        ],
    );
    refused(
        "attribute-as-context-type",
        &policy,
        "Type not a type",
        |refusal| matches!(refusal, Refusal::AttributeForType { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// An attribute as a type transition's result.
#[test]
fn an_attribute_as_a_transition_s_result_is_refused_in_both() {
    let policy = with(
        "an attribute as a transition's result",
        [
            Statement::TypeAttribute(name("domain")),
            Statement::TypeTransition {
                source: name("kernel_t"),
                target: Target::Itself,
                class: name("file"),
                object: None,
                result: name("domain"),
            },
        ],
    );
    refused(
        "attribute-as-result",
        &policy,
        "must be a type",
        |refusal| matches!(refusal, Refusal::AttributeForType { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Attributes that hold one another round.
#[test]
fn attributes_that_hold_one_another_round_are_refused_in_both() {
    let policy = with(
        "attributes round",
        [
            Statement::TypeAttribute(name("first")),
            Statement::TypeAttribute(name("second")),
            Statement::TypeAttributeSet {
                attribute: name("first"),
                members: set(&["second"]),
            },
            Statement::TypeAttributeSet {
                attribute: name("second"),
                members: set(&["first", "kernel_t"]),
            },
            rule(Access::Allow, "first", "self", "file", &["read"]),
        ],
    );
    refused("attribute-cycle", &policy, "Self-reference", |refusal| {
        *refusal == Refusal::Cycle(vec![name("first"), name("second")])
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A class its order leaves out.
#[test]
fn a_class_out_of_its_order_is_refused_in_both() {
    let policy = with("a class out of order", [class("dir", &["search"])]);
    refused("unordered-class", &policy, "classorder", |refusal| {
        matches!(
            refusal,
            Refusal::Unordered {
                order: Order::Classes,
                ..
            }
        )
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A class of more permissions, its own and its common's, than an access
/// vector has bits.
#[test]
fn a_class_of_more_than_thirty_two_permissions_is_refused_in_both() {
    let own: Vec<String> = (0..20).map(|at| format!("own{at}")).collect();
    let shared: Vec<String> = (0..20).map(|at| format!("shared{at}")).collect();
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    let shared: Vec<&str> = shared.iter().map(String::as_str).collect();
    let mut policy = without(&Statement::ClassOrder(list(&["file"])));
    for statement in [
        Statement::ClassOrder(list(&["file", "wide"])),
        class("wide", &own),
        Statement::Common {
            name: name("many"),
            permissions: atomos_selinux_policy::Permissions::new(list(&shared))
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
        },
        Statement::ClassCommon {
            class: name("wide"),
            common: name("many"),
        },
    ] {
        policy.insert(reason("a wide class"), statement);
    }
    refused(
        "too-many-permissions",
        &policy,
        "Too many permissions",
        |refusal| {
            *refusal
                == Refusal::Permissions {
                    class: name("wide"),
                    count: 40,
                }
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A context whose role its user does not hold.
#[test]
fn a_role_its_user_does_not_hold_is_refused_in_both() {
    let policy = with(
        "a role the user lacks",
        [
            Statement::Role(name("person_r")),
            Statement::RoleType {
                role: name("person_r"),
                kind: name("kernel_t"),
            },
            Statement::PortContext {
                protocol: Protocol::Tcp,
                ports: Ports::one(22),
                context: context("system_u", "person_r", "kernel_t"),
            },
        ],
    );
    refused(
        "role-of-no-user",
        &policy,
        "is invalid for user",
        |refusal| matches!(refusal, Refusal::RoleOfUser { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A context whose type its role does not hold.
#[test]
fn a_type_its_role_does_not_hold_is_refused_in_both() {
    let policy = with(
        "a type the role lacks",
        [
            Statement::Type(name("sshd_t")),
            Statement::PortContext {
                protocol: Protocol::Tcp,
                ports: Ports::one(22),
                context: context("system_u", "system_r", "sshd_t"),
            },
        ],
    );
    refused(
        "type-of-no-role",
        &policy,
        "is invalid for role",
        |refusal| matches!(refusal, Refusal::TypeOfRole { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A user without its default level.
#[test]
fn a_user_without_its_level_is_refused_in_both() {
    let policy = without(&Statement::UserLevel {
        user: name("system_u"),
        level: policies::level(&[]),
    });
    refused(
        "user-without-level",
        &policy,
        "does not have a default level",
        |refusal| matches!(refusal, Refusal::Unlevelled { level: true, .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A policy without an initial security identifier.
#[test]
fn a_policy_without_an_initial_identifier_is_refused_in_both() {
    let policy = without_all(&whole(), |statement| {
        matches!(
            statement,
            Statement::Sid(_) | Statement::SidOrder(_) | Statement::SidContext { .. }
        )
    });
    refused("no-sid", &policy, "At least one initial sid", |refusal| {
        *refusal == Refusal::NoSid
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A member no statement declares.
#[test]
fn an_undeclared_member_is_refused_in_both() {
    let policy = with(
        "an undeclared member",
        [
            Statement::TypeAttribute(name("domain")),
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: set(&["kernel_t", "ghost_t"]),
            },
        ],
    );
    refused(
        "undeclared-member",
        &policy,
        "Failed to resolve",
        |refusal| {
            matches!(refusal, Refusal::Undeclared { name: undeclared, .. }
            if *undeclared == name("ghost_t"))
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// 03-cilparse's corpus seed
/// (`fuzz/corpus/read_selinux_policy/a-program-and-the-base.cil`), a
/// program's part and the base's MLS part without the rest of the base,
/// read and printed whole: it names what nothing declares.
#[test]
fn the_reader_s_corpus_seed_printed_whole_is_refused_in_both() {
    let seed = include_str!("../../../fuzz/corpus/read_selinux_policy/a-program-and-the-base.cil");
    let policy = Policy::read(seed).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    refused(
        "a-program-and-the-base",
        &policy,
        "Failed to resolve",
        |refusal| {
            matches!(refusal, Refusal::Undeclared { by, .. }
            if by.reasons.iter().all(|reason| reason.text().starts_with("unbound: ")))
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A category no statement declares, in a level.
#[test]
fn an_undeclared_category_is_refused_in_both() {
    let mut policy = without(&Statement::UserRange {
        user: name("system_u"),
        range: atomos_selinux_policy::Range {
            low: policies::level(&[]),
            high: policies::level(&["c0"]),
        },
    });
    policy.insert(
        reason("an undeclared category"),
        Statement::UserRange {
            user: name("system_u"),
            range: atomos_selinux_policy::Range {
                low: policies::level(&[]),
                high: atomos_selinux_policy::Level {
                    sensitivity: name("s0"),
                    categories: Some(Categories::Run {
                        first: name("c0"),
                        last: name("c9"),
                    }),
                },
            },
        },
    );
    refused(
        "undeclared-category",
        &policy,
        "Failed to resolve",
        |refusal| {
            matches!(
                refusal,
                Refusal::Undeclared {
                    wanted: Wanted::Category,
                    ..
                }
            )
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// The objects' role named and not declared: CIL declares no role itself.
#[test]
fn the_objects_role_undeclared_is_refused_in_both() {
    let policy = without(&Statement::Role(name("object_r")));
    refused(
        "objects-role-undeclared",
        &policy,
        "Failed to resolve",
        |refusal| {
            matches!(refusal, Refusal::Undeclared { name: role, wanted: Wanted::Role, .. }
            if *role == name("object_r"))
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A permission a class holds of its own and of its common.
#[test]
fn a_permission_of_a_class_and_of_its_common_is_refused_in_both() {
    let policy = with(
        "a permission twice",
        [
            Statement::Common {
                name: name("shared"),
                permissions: atomos_selinux_policy::Permissions::new(list(&["read"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            },
            Statement::ClassCommon {
                class: name("file"),
                common: name("shared"),
            },
        ],
    );
    refused(
        "permission-twice",
        &policy,
        "Duplicate permissions",
        |refusal| {
            *refusal
                == Refusal::PermissionTwice {
                    class: name("file"),
                    permission: name("read"),
                }
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// An initial identifier given two contexts.
#[test]
fn an_identifier_of_two_contexts_is_refused_in_both() {
    let policy = with(
        "a second context",
        [
            Statement::Type(name("init_t")),
            Statement::RoleType {
                role: name("system_r"),
                kind: name("init_t"),
            },
            Statement::SidContext {
                sid: name("kernel"),
                context: context("system_u", "system_r", "init_t"),
            },
        ],
    );
    refused(
        "sid-context-twice",
        &policy,
        "more than one context",
        |refusal| matches!(refusal, Refusal::Redeclared { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// The class order stated twice, the second adding a class: `secilc`
/// merges the two; atomos states each order once, by one statement, as the
/// model holds it (the cut: "order is the model's").
#[test]
fn an_order_stated_twice_is_refused_by_atomos_alone() {
    let policy = with(
        "a second order",
        [
            class("dir", &["search"]),
            Statement::ClassOrder(list(&["file", "dir"])),
        ],
    );
    stricter("order-twice", &policy, |refusal| {
        matches!(
            refusal,
            Refusal::OrderTwice {
                order: Order::Classes,
                ..
            }
        )
    });
}

/// A port's context of `user`, `role` and `kernel_t` from `low` to `high`.
fn port(role: &str, low: Level, high: Level) -> Statement {
    Statement::PortContext {
        protocol: Protocol::Tcp,
        ports: Ports::one(22),
        context: atomos_selinux_policy::Context {
            user: name("system_u"),
            role: name(role),
            kind: name("kernel_t"),
            range: atomos_selinux_policy::Range { low, high },
        },
    }
}

/// The level `s0` with the categories `categories`.
fn at(categories: Categories) -> Level {
    Level {
        sensitivity: name("s0"),
        categories: Some(categories),
    }
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A level holding a category its sensitivity may not be given.
#[test]
fn a_category_its_sensitivity_may_not_hold_is_refused_in_both() {
    let policy = two_categories(
        false,
        [port(
            "object_r",
            policies::level(&[]),
            at(Categories::Each(set(&["c1"]))),
        )],
    );
    refused(
        "category-of-no-sensitivity",
        &policy,
        "cannot be used with sensitivity",
        |refusal| matches!(refusal, Refusal::CategoryOfSensitivity { category, .. } if *category == name("c1")),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A run of categories backwards in the category order.
#[test]
fn a_run_of_categories_backwards_is_refused_in_both() {
    let backwards = Categories::Run {
        first: name("c1"),
        last: name("c0"),
    };
    let policy = two_categories(
        true,
        [port("object_r", policies::level(&[]), at(backwards))],
    );
    refused(
        "categories-backwards",
        &policy,
        "Invalid category range",
        |refusal| matches!(refusal, Refusal::Backwards { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A range whose high level does not dominate its low.
#[test]
fn a_range_whose_high_does_not_dominate_its_low_is_refused_in_both() {
    let policy = with(
        "a range upside down",
        [port(
            "object_r",
            at(Categories::Each(set(&["c0"]))),
            policies::level(&[]),
        )],
    );
    refused(
        "range-undominated",
        &policy,
        "must be a subset",
        |refusal| matches!(refusal, Refusal::Undominated { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A process's context reaching a category beyond its user's range.
#[test]
fn a_context_beyond_its_user_s_range_is_refused_in_both() {
    let all = Categories::Run {
        first: name("c0"),
        last: name("c1"),
    };
    let policy = two_categories(true, [port("system_r", policies::level(&[]), at(all))]);
    refused(
        "context-beyond-user",
        &policy,
        "is invalid for user",
        |refusal| matches!(refusal, Refusal::OutsideUser { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// An object's context reaching beyond its user's categories, which the
/// objects' role may.
#[test]
fn an_object_s_context_beyond_its_user_s_categories_compiles_in_both() {
    let all = Categories::Run {
        first: name("c0"),
        last: name("c1"),
    };
    let policy = two_categories(true, [port("object_r", policies::level(&[]), at(all))]);
    accepted("object-beyond-user", &policy);
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A user's default level outside its range.
#[test]
fn a_default_level_outside_its_user_s_range_is_refused_in_both() {
    let mut policy = without_all(&two_categories(true, []), |statement| {
        matches!(statement, Statement::UserLevel { .. })
    });
    policy.insert(
        reason("a default level too high"),
        Statement::UserLevel {
            user: name("system_u"),
            level: at(Categories::Each(set(&["c1"]))),
        },
    );
    refused(
        "default-level-outside",
        &policy,
        "Default level is invalid",
        |refusal| matches!(refusal, Refusal::OutsideUser { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A user given no role, the objects' neither, naming an object's
/// context.
#[test]
fn a_user_without_the_objects_role_labels_no_object_in_both() {
    let policy = with(
        "a user of no role",
        [
            Statement::User(name("object_u")),
            Statement::UserLevel {
                user: name("object_u"),
                level: policies::level(&[]),
            },
            Statement::UserRange {
                user: name("object_u"),
                range: atomos_selinux_policy::Range {
                    low: policies::level(&[]),
                    high: policies::level(&[]),
                },
            },
            Statement::PortContext {
                protocol: Protocol::Tcp,
                ports: Ports::one(22),
                context: context("object_u", "object_r", "kernel_t"),
            },
        ],
    );
    refused(
        "user-of-no-role",
        &policy,
        "No roles given to the user object_u",
        |refusal| matches!(refusal, Refusal::RoleOfUser { user, .. } if *user == name("object_u")),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A policy whose rules reach no pair of types: the kernel's table of
/// rules would be empty.
#[test]
fn a_policy_that_grants_nothing_is_refused_in_both() {
    let policy = without(&rule(Access::Allow, "kernel_t", "self", "file", &["read"]));
    refused("no-rule", &policy, "at least one avrule", |refusal| {
        *refusal == Refusal::NoRule
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A policy whose one rule is a type transition by no object name: the
/// kernel's table holds it.
#[test]
fn a_policy_of_one_transition_compiles_in_both() {
    let mut policy = without(&rule(Access::Allow, "kernel_t", "self", "file", &["read"]));
    policy.insert(
        reason("one transition"),
        Statement::TypeTransition {
            source: name("kernel_t"),
            target: Target::Itself,
            class: name("file"),
            object: None,
            result: name("kernel_t"),
        },
    );
    accepted("one-transition", &policy);
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Two type transitions that give one source type, target type and class
/// different types, one of them through an attribute.
#[test]
fn transitions_that_give_two_types_are_refused_in_both() {
    let policy = with(
        "two types of one transition",
        domains().into_iter().chain([
            transition("init_t", "kernel_t", "file", None, "sshd_t"),
            transition("domain", "kernel_t", "file", None, "unbound_t"),
        ]),
    );
    refused(
        "conflicting-type-transitions",
        &policy,
        "Conflicting type rules",
        |refusal| {
            matches!(
                refusal,
                Refusal::Conflicting {
                    domain,
                    object: None,
                    range: false,
                    ..
                } if *domain == name("init_t")
            )
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Two transitions by one object name that give one pair of types
/// different types: one on `self`, one on the type by an attribute.
#[test]
fn transitions_by_one_name_that_give_two_types_are_refused_in_both() {
    let policy = with(
        "two types of one name",
        domains().into_iter().chain([
            transition("init_t", "self", "file", Some("run"), "sshd_t"),
            transition("domain", "init_t", "file", Some("run"), "unbound_t"),
        ]),
    );
    refused(
        "conflicting-name-transitions",
        &policy,
        "Conflicting name type transition rules",
        |refusal| {
            matches!(
                refusal,
                Refusal::Conflicting {
                    domain,
                    target,
                    object: Some(_),
                    range: false,
                    ..
                } if *domain == name("init_t") && *target == name("init_t")
            )
        },
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Two range transitions of one key that give different ranges.
#[test]
fn range_transitions_that_give_two_ranges_are_refused_in_both() {
    let policy = with(
        "two ranges of one transition",
        [
            range_transition("kernel_t", None),
            range_transition("kernel_t", Some(Categories::Each(set(&["c0"])))),
        ],
    );
    refused(
        "conflicting-range-transitions",
        &policy,
        "Conflicting Range transition rules",
        |refusal| matches!(refusal, Refusal::Conflicting { range: true, .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Transitions that agree: one type given by a type and by its attribute;
/// another type by an object name, and a third by another name, beside the
/// transition by no name; one range stated as a run and as categories
/// each; and a range transition of the key a type transition has.
#[test]
fn transitions_that_agree_compile_in_both() {
    let policy = two_categories(
        true,
        domains().into_iter().chain([
            transition("init_t", "kernel_t", "file", None, "sshd_t"),
            transition("domain", "kernel_t", "file", None, "sshd_t"),
            transition("init_t", "kernel_t", "file", Some("run"), "unbound_t"),
            transition("init_t", "kernel_t", "file", Some("lock"), "init_t"),
            transition("kernel_t", "self", "file", None, "kernel_t"),
            range_transition("kernel_t", Some(Categories::Each(set(&["c0", "c1"])))),
            range_transition(
                "kernel_t",
                Some(Categories::Run {
                    first: name("c0"),
                    last: name("c1"),
                }),
            ),
        ]),
    );
    accepted("transitions-that-agree", &policy);
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A class given two commons.
#[test]
fn a_class_of_two_commons_is_refused_in_both() {
    let common = |common: &str| Statement::Common {
        name: name(common),
        permissions: atomos_selinux_policy::Permissions::new(list(&["append"]))
            .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
    };
    let policy = with(
        "two commons",
        [
            common("first"),
            common("second"),
            Statement::ClassCommon {
                class: name("file"),
                common: name("first"),
            },
            Statement::ClassCommon {
                class: name("file"),
                common: name("second"),
            },
        ],
    );
    refused(
        "class-of-two-commons",
        &policy,
        "more than one common",
        |refusal| matches!(refusal, Refusal::Redeclared { name: class, .. } if *class == name("file")),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A user given two default levels.
#[test]
fn a_user_of_two_default_levels_is_refused_in_both() {
    let policy = with(
        "a second default level",
        [Statement::UserLevel {
            user: name("system_u"),
            level: policies::level(&["c0"]),
        }],
    );
    refused(
        "user-level-twice",
        &policy,
        "Conflicting userlevel",
        |refusal| matches!(refusal, Refusal::Redeclared { name: user, .. } if *user == name("system_u")),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A user without its range.
#[test]
fn a_user_without_its_range_is_refused_in_both() {
    let policy = without_all(&whole(), |statement| {
        matches!(statement, Statement::UserRange { .. })
    });
    refused(
        "user-without-range",
        &policy,
        "does not have a level range",
        |refusal| matches!(refusal, Refusal::Unlevelled { level: false, .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// Members given to a type, which is no attribute.
#[test]
fn members_of_a_type_are_refused_in_both() {
    let policy = with(
        "members of a type",
        [
            Statement::Type(name("init_t")),
            Statement::TypeAttributeSet {
                attribute: name("kernel_t"),
                members: set(&["init_t"]),
            },
        ],
    );
    refused(
        "members-of-a-type",
        &policy,
        "Attribute type not an attribute",
        |refusal| matches!(refusal, Refusal::TypeForAttribute { name: named, .. } if *named == name("kernel_t")),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// An initial identifier its order leaves out.
#[test]
fn an_identifier_out_of_its_order_is_refused_in_both() {
    let policy = with("an identifier out of order", [Statement::Sid(name("init"))]);
    refused("unordered-sid", &policy, "not in sidorder", |refusal| {
        matches!(
            refusal,
            Refusal::Unordered {
                order: Order::Sids,
                ..
            }
        )
    });
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A range whose high sensitivity is below its low.
#[test]
fn a_range_whose_high_sensitivity_is_below_its_low_is_refused_in_both() {
    let high = Level {
        sensitivity: name("s1"),
        categories: None,
    };
    let policy = two_sensitivities([port("object_r", high, policies::level(&[]))]);
    refused(
        "sensitivity-undominated",
        &policy,
        "does not dominate",
        |refusal| matches!(refusal, Refusal::Undominated { .. }),
    );
}

/// Verifies: M4.329. Technique: differential. Oracle: reference.
///
/// A context reaching a sensitivity above its user's range.
#[test]
fn a_context_above_its_user_s_sensitivity_is_refused_in_both() {
    let high = Level {
        sensitivity: name("s1"),
        categories: None,
    };
    let policy = two_sensitivities([port("object_r", policies::level(&[]), high)]);
    refused(
        "context-above-user",
        &policy,
        "is invalid for user",
        |refusal| matches!(refusal, Refusal::OutsideUser { .. }),
    );
}
