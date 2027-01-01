// SPDX-License-Identifier: Apache-2.0

//! Every refusal, partition by partition, and what it says: the name, the
//! statements by their text and reasons, and what to do. The refusals
//! `secilc` shares are held to its verdict in `oracle.rs`; here each
//! symbol table, order and declaration is reached, and each sentence read.

#[path = "common/policies.rs"]
mod policies;

use atomos_selinux_compiler::{Expanded, Order, Refusal, Refusals, Wanted};
use atomos_selinux_policy::{
    Access, Categories, Constraint, Level, LevelPair, Membership, Policy, Range, Relation,
    Statement, Subject, Target, Transition,
};

use policies::{
    context, level, list, name, reason, refusals, rule, set, whole, with, without, without_all,
};

/// The one refusal of `policy`, said.
fn said(policy: &Policy) -> String {
    let refusals = refusals(policy);
    let [refusal] = refusals.refusals() else {
        panic!("more than one refusal: {}", atomos_error::said(&refusals));
    };
    refusal.to_string()
}

/// Verifies: M4.329. Technique: partition -- each symbol table a place
/// looks in. Oracle: specification (libsepol 3.12.2's symbol tables).
#[test]
fn a_name_is_looked_up_in_the_table_its_place_names() {
    let at = |level_name: &str| Level {
        sensitivity: name(level_name),
        categories: Some(Categories::Each(set(&["c7"]))),
    };
    let policy = with(
        "names nowhere",
        [
            Statement::ClassCommon {
                class: name("file"),
                common: name("nothing"),
            },
            Statement::RoleType {
                role: name("ghost_r"),
                kind: name("kernel_t"),
            },
            Statement::UserRole {
                user: name("ghost_u"),
                role: name("system_r"),
            },
            Statement::TypeAttributeSet {
                attribute: name("kernel_t"),
                members: set(&["kernel_t"]),
            },
            Statement::SidOrder(list(&["kernel", "ghost"])),
            Statement::RangeTransition {
                source: name("kernel_t"),
                target: name("kernel_t"),
                class: name("file"),
                range: Range {
                    low: at("s7"),
                    high: level(&[]),
                },
            },
            Statement::SensitivityCategory {
                sensitivity: name("s0"),
                categories: Categories::Run {
                    first: name("c0"),
                    last: name("c3"),
                },
            },
        ],
    );
    let refusals = refusals(&policy);
    // In their order: the undeclared by name, then the type named where an
    // attribute must stand, then the order stated twice; each by its kind,
    // so that no refusal of one kind stands in for another.
    let found: Vec<(&str, &str, Wanted)> = refusals
        .refusals()
        .iter()
        .map(|refusal| match refusal {
            Refusal::Undeclared { name, wanted, .. } => ("undeclared", name.text(), *wanted),
            Refusal::TypeForAttribute { name, .. } => {
                ("a type for an attribute", name.text(), Wanted::Attribute)
            }
            Refusal::OrderTwice { order, .. } => ("an order twice", order.word(), order.orders()),
            other => panic!("{other}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            ("undeclared", "c3", Wanted::Category),
            ("undeclared", "c7", Wanted::Category),
            ("undeclared", "ghost", Wanted::Sid),
            ("undeclared", "ghost_r", Wanted::Role),
            ("undeclared", "ghost_u", Wanted::User),
            ("undeclared", "nothing", Wanted::Common),
            ("undeclared", "s7", Wanted::Sensitivity),
            ("a type for an attribute", "kernel_t", Wanted::Attribute),
            ("an order twice", "sidorder", Wanted::Sid),
        ]
    );
    let words: Vec<&str> = [
        Wanted::Type,
        Wanted::TypeOrAttribute,
        Wanted::Attribute,
        Wanted::Role,
        Wanted::User,
        Wanted::Class,
        Wanted::Common,
        Wanted::Sid,
        Wanted::Sensitivity,
        Wanted::Category,
    ]
    .iter()
    .map(|wanted| wanted.word())
    .collect();
    assert_eq!(
        words,
        [
            "type",
            "type or type attribute",
            "type attribute",
            "role",
            "SELinux user",
            "class",
            "common",
            "initial security identifier",
            "sensitivity",
            "category",
        ]
    );
}

/// Verifies: M4.329. Technique: partition -- each statement whose names
/// are looked up, beside those `oracle.rs` reaches. Oracle: specification.
#[test]
fn every_statement_s_names_are_looked_up() {
    let negated = Constraint::negation(Constraint::types(
        Subject::Source,
        Membership::NotAmong,
        set(&["ghost_a"]),
    ))
    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let both = Constraint::or(
        Constraint::levels(Relation::Dominates, LevelPair::LowLow),
        Constraint::types(Transition::Process, Membership::Among, set(&["ghost_b"])),
    )
    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)));
    let policy = with(
        "every place",
        [
            Statement::MlsConstrain {
                class: name("file"),
                permissions: set(&["read"]),
                constraint: Constraint::and(negated.clone(), negated)
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            },
            Statement::MlsValidateTransition {
                class: name("ghost_c"),
                constraint: both,
            },
            Statement::TypeTransition {
                source: name("ghost_d"),
                target: Target::Named(name("ghost_e")),
                class: name("file"),
                object: None,
                result: name("kernel_t"),
            },
            rule(Access::Allow, "kernel_t", "ghost_f", "file", &["read"]),
            rule(Access::Allow, "kernel_t", "self", "ghost_g", &["read"]),
            Statement::UserLevel {
                user: name("ghost_u"),
                level: level(&[]),
            },
            Statement::UserRange {
                user: name("ghost_v"),
                range: Range {
                    low: level(&[]),
                    high: level(&[]),
                },
            },
            Statement::FileSystemUse {
                labelling: atomos_selinux_policy::Labelling::Task,
                file_system: atomos_selinux_policy::FileSystemName::new("pipefs")
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
                context: context("ghost_w", "ghost_r", "ghost_t"),
            },
        ],
    );
    let refusals = refusals(&policy);
    let mut undeclared: Vec<&str> = refusals
        .refusals()
        .iter()
        .filter_map(|refusal| match refusal {
            Refusal::Undeclared { name, .. } => Some(name.text()),
            _ => None,
        })
        .collect();
    undeclared.sort_unstable();
    undeclared.dedup();
    assert_eq!(
        undeclared,
        [
            "ghost_a", "ghost_b", "ghost_c", "ghost_d", "ghost_e", "ghost_f", "ghost_g", "ghost_r",
            "ghost_t", "ghost_u", "ghost_v", "ghost_w"
        ]
    );
    // A user named by a level and a range alone has neither.
    assert!(refusals.refusals().iter().any(|refusal| matches!(
        refusal,
        Refusal::Undeclared {
            wanted: Wanted::User,
            ..
        }
    )));
}

/// Verifies: M4.329. Technique: partition -- each table a name is declared
/// twice in. Oracle: specification (`cil_verify`'s re-declaration).
#[test]
fn a_second_declaration_of_one_name_is_refused_naming_both() {
    let policy = with(
        "second declarations",
        [
            Statement::Common {
                name: name("one"),
                permissions: atomos_selinux_policy::Permissions::new(list(&["append"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            },
            Statement::Common {
                name: name("one"),
                permissions: atomos_selinux_policy::Permissions::new(list(&["lock"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            },
            Statement::ClassCommon {
                class: name("file"),
                common: name("one"),
            },
            Statement::ClassCommon {
                class: name("file"),
                common: name("two"),
            },
            Statement::Common {
                name: name("two"),
                permissions: atomos_selinux_policy::Permissions::new(list(&["lock"]))
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
            },
            Statement::UserLevel {
                user: name("system_u"),
                level: level(&["c0"]),
            },
            Statement::UserRange {
                user: name("system_u"),
                range: Range {
                    low: level(&[]),
                    high: level(&[]),
                },
            },
        ],
    );
    let refusals = refusals(&policy);
    let names: Vec<&str> = refusals
        .refusals()
        .iter()
        .map(|refusal| match refusal {
            Refusal::Redeclared { name, .. } => name.text(),
            other => panic!("{other}"),
        })
        .collect();
    assert_eq!(names, ["file", "one", "system_u", "system_u"]);
    let Refusal::Redeclared { first, second, .. } = &refusals.refusals()[1] else {
        panic!("a second declaration");
    };
    assert_eq!(
        refusals.refusals()[1].to_string(),
        format!("`one` is declared by {first} and again by {second}: declare it once")
    );
    assert_eq!(
        first.to_string(),
        "`(common one (append))` (for \"the base: second declarations\")"
    );
}

/// Verifies: M4.329. Technique: partition -- each order, and a kind whose
/// order is missing. Oracle: specification (`__cil_verify_ordered`).
#[test]
fn every_order_names_each_name_of_its_kind() {
    let mut policy = without(&Statement::SensitivityOrder(list(&["s0"])));
    for statement in [
        Statement::Sid(name("init")),
        Statement::Sensitivity(name("s1")),
        Statement::Category(name("c1")),
    ] {
        policy.insert(reason("names out of order"), statement);
    }
    let refusals = refusals(&policy);
    let found: Vec<(Order, &str)> = refusals
        .refusals()
        .iter()
        .map(|refusal| match refusal {
            Refusal::Unordered { order, name } => (*order, name.text()),
            other => panic!("{other}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            (Order::Sids, "init"),
            (Order::Sensitivities, "s0"),
            (Order::Sensitivities, "s1"),
            (Order::Categories, "c1"),
        ]
    );
    assert_eq!(
        refusals.refusals()[0].to_string(),
        "the initial security identifier `init` is in no sidorder: name it in the sidorder"
    );
    let words: Vec<(&str, &str)> = Order::ALL
        .iter()
        .map(|order| (order.word(), order.orders().word()))
        .collect();
    assert_eq!(
        words,
        [
            ("classorder", "class"),
            ("sidorder", "initial security identifier"),
            ("sensitivityorder", "sensitivity"),
            ("categoryorder", "category"),
        ]
    );
}

/// Verifies: M4.329. Technique: partition -- a level missing, a range
/// missing. Oracle: specification (`__cil_verify_user_pre_eval`).
#[test]
fn a_user_without_its_range_is_refused() {
    let policy = without(&Statement::UserRange {
        user: name("system_u"),
        range: Range {
            low: level(&[]),
            high: level(&["c0"]),
        },
    });
    assert_eq!(
        said(&policy),
        "the user `system_u` has no range: state its `userlevel` and its `userrange`"
    );
}

/// Verifies: M4.329. Technique: partition -- one sentence per refusal.
/// Oracle: specification (§6: what happened, and what to do).
#[test]
fn each_refusal_says_what_is_wrong_and_what_to_do() {
    let undeclared = with(
        "a ghost",
        [rule(Access::Allow, "ghost_t", "self", "file", &["read"])],
    );
    assert_eq!(
        said(&undeclared),
        "`ghost_t` is no type or type attribute the policy declares, named by \
         `(allow ghost_t self (file (read)))` (for \"the base: a ghost\"): declare it, or \
         name one it declares"
    );
    let foreign = with(
        "a foreign permission",
        [rule(Access::Allow, "kernel_t", "self", "file", &["append"])],
    );
    assert_eq!(
        said(&foreign),
        "`append` is no permission of the class `file`, named by \
         `(allow kernel_t self (file (append)))` (for \"the base: a foreign permission\"): \
         name one of its own or of its common"
    );
    let round = with(
        "round",
        [
            Statement::TypeAttribute(name("b")),
            Statement::TypeAttribute(name("a")),
            Statement::TypeAttribute(name("c")),
            Statement::TypeAttributeSet {
                attribute: name("c"),
                members: set(&["a"]),
            },
            Statement::TypeAttributeSet {
                attribute: name("b"),
                members: set(&["c"]),
            },
            Statement::TypeAttributeSet {
                attribute: name("a"),
                members: set(&["b"]),
            },
        ],
    );
    assert_eq!(
        said(&round),
        "the type attributes `a`, `b`, `c` hold one another round: take one membership away"
    );
    let mut sidless = Policy::new();
    sidless.insert(reason("nothing"), Statement::Type(name("kernel_t")));
    assert_eq!(
        said(&sidless),
        "the policy declares no initial security identifier: declare at least the kernel's"
    );
    let wide = Refusal::Permissions {
        class: name("wide"),
        count: 40,
    };
    assert_eq!(
        wide.to_string(),
        "the class `wide` has 40 permissions of its own and of its common together: at most 32"
    );
}

/// Verifies: M4.329. Technique: partition -- a context's role its user
/// lacks, its type its role lacks, through an attribute and not. Oracle:
/// specification (`__cil_verify_context`).
#[test]
fn a_context_s_role_and_type_are_held_by_its_user_and_its_role() {
    let held = with(
        "a domain by its attribute",
        [
            Statement::Type(name("init_t")),
            Statement::TypeAttribute(name("domain")),
            Statement::TypeAttributeSet {
                attribute: name("domain"),
                members: set(&["init_t"]),
            },
            Statement::RoleType {
                role: name("system_r"),
                kind: name("domain"),
            },
            Statement::SidContext {
                sid: name("init"),
                context: context("system_u", "system_r", "init_t"),
            },
            Statement::Sid(name("init")),
        ],
    );
    let mut ordered = without_all(&held, |statement| {
        *statement == Statement::SidOrder(list(&["kernel"]))
    });
    ordered.insert(
        reason("both"),
        Statement::SidOrder(list(&["kernel", "init"])),
    );
    assert!(Expanded::new(&ordered).is_ok());
    let foreign = with(
        "a role of nobody",
        [
            Statement::Role(name("person_r")),
            Statement::RoleType {
                role: name("person_r"),
                kind: name("kernel_t"),
            },
            Statement::FileContext {
                pattern: atomos_selinux_policy::FilePattern::new("/home")
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
                kind: atomos_selinux_policy::FileKind::Directory,
                context: context("system_u", "person_r", "kernel_t"),
            },
        ],
    );
    assert_eq!(
        said(&foreign),
        "the role `person_r` is no role of the user `system_u`, in `(filecon \"/home\" dir \
         (system_u person_r kernel_t ((s0) (s0))))` (for \"the base: a role of nobody\"): give \
         the user the role"
    );
    let unheld = with(
        "a type of no role",
        [
            Statement::Type(name("sshd_t")),
            Statement::GenericFileSystemContext {
                file_system: atomos_selinux_policy::FileSystemName::new("proc")
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
                path: atomos_selinux_policy::FileSystemPath::new("/")
                    .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
                kind: atomos_selinux_policy::FileKind::Any,
                context: context("system_u", "system_r", "sshd_t"),
            },
        ],
    );
    assert!(said(&unheld).starts_with("the type `sshd_t` is no type of the role `system_r`"));
}

/// Verifies: M4.329. Technique: partition -- one refusal, several; an
/// attribute where a type must stand. Oracle: specification.
#[test]
fn every_refusal_found_is_said_in_one_list() {
    let policy = with(
        "two faults",
        [
            Statement::TypeAttribute(name("domain")),
            Statement::SidContext {
                sid: name("kernel"),
                context: context("system_u", "object_r", "domain"),
            },
            rule(Access::Allow, "ghost_t", "self", "file", &["read"]),
        ],
    );
    let refusals = refusals(&policy);
    let said = refusals.to_string();
    assert!(
        said.starts_with("the policy is refused for 3 reasons:\n- "),
        "{said}"
    );
    assert!(
        said.contains("`domain` is a type attribute, named by `(sidcontext kernel"),
        "{said}"
    );
    let one = Refusals::clone(&refusals);
    assert_eq!(one, refusals);
    let mut again = whole();
    again.insert(reason("a type again"), Statement::Type(name("kernel_t")));
    assert!(Expanded::new(&again).is_ok());
    let mut single = Policy::new();
    single.insert(reason("nothing"), Statement::Type(name("kernel_t")));
    assert!(Expanded::new(&single).err().is_some_and(|refusals| {
        refusals
            .to_string()
            .starts_with("the policy is refused for 1 reason:\n- ")
    }));
}

/// Verifies: M4.329. Technique: partition -- the refusals of orders,
/// levels, ranges and neverallows, each said. Oracle: specification (§6).
#[test]
fn each_refusal_of_an_order_a_level_or_a_neverallow_says_what_to_do() {
    let by = atomos_selinux_compiler::Origin {
        statement: Statement::Category(name("c1")),
        reasons: vec![reason("one"), reason("two")],
    };
    let violation = atomos_selinux_compiler::Violation {
        neverallow: by.clone(),
        allow: by.clone(),
        permissions: vec![name("read"), name("write")],
        pairs: vec![(name("a_t"), name("b_t"))],
    };
    let cases = [
        (
            Refusal::OrderTwice {
                order: Order::Categories,
                first: by.clone(),
                second: by.clone(),
            },
            "the categoryorder is stated by `(category c1)` (for \"the base: one\" and \"the \
             base: two\") and again by `(category c1)` (for \"the base: one\" and \"the base: \
             two\"): state it once",
        ),
        (
            Refusal::Unlevelled {
                user: name("system_u"),
                level: true,
            },
            "the user `system_u` has no default level: state its `userlevel` and its `userrange`",
        ),
        (
            Refusal::CategoryOfSensitivity {
                category: name("c1"),
                sensitivity: name("s0"),
                by: by.clone(),
            },
            "the category `c1` is no category the sensitivity `s0` may hold, in `(category c1)` \
             (for \"the base: one\" and \"the base: two\"): give it to the sensitivity by \
             `sensitivitycategory`, or take it from the level",
        ),
        (
            Refusal::Backwards {
                first: name("c1"),
                last: name("c0"),
                by: by.clone(),
            },
            "the categories `c1` to `c0` run backwards in the category order, in `(category c1)` \
             (for \"the base: one\" and \"the base: two\"): name the earlier first",
        ),
        (
            Refusal::Undominated { by: by.clone() },
            "a range in `(category c1)` (for \"the base: one\" and \"the base: two\") has a high \
             level that does not dominate its low: raise the high level, or lower the low",
        ),
        (
            Refusal::OutsideUser {
                user: name("system_u"),
                by: by.clone(),
            },
            "`(category c1)` (for \"the base: one\" and \"the base: two\") reaches outside the \
             range of the user `system_u`: keep it inside, or widen the user's range",
        ),
        (
            Refusal::AttributeForType {
                name: name("domain"),
                by: by.clone(),
            },
            "`domain` is a type attribute, named by `(category c1)` (for \"the base: one\" and \
             \"the base: two\") where a type must stand: name a type",
        ),
        (
            Refusal::TypeForAttribute {
                name: name("kernel_t"),
                by,
            },
            "`kernel_t` is a type, named by `(category c1)` (for \"the base: one\" and \"the \
             base: two\") where a type attribute must stand: name an attribute",
        ),
    ];
    let more = [
        (
            Refusal::NoRule,
            "the policy's rules reach no pair of types: grant at least one access by an `allow` \
             whose source and target hold types",
        ),
        (
            Refusal::PermissionTwice {
                class: name("file"),
                permission: name("read"),
            },
            "the class `file` holds `read` of its own and of its common: hold it once",
        ),
    ];
    for (refusal, said) in cases.into_iter().chain(more) {
        assert_eq!(refusal.to_string(), said);
    }
    assert_eq!(
        Refusal::NeverAllowed(violation.clone()).to_string(),
        violation.to_string()
    );
}

/// Verifies: M4.329. Technique: partition -- a sensitivity given a run of
/// categories backwards. Oracle: specification (`cil_post`'s category
/// ranges).
#[test]
fn a_sensitivity_given_a_run_backwards_is_refused() {
    let mut policy = without_all(&whole(), |statement| {
        matches!(
            statement,
            Statement::CategoryOrder(_) | Statement::SensitivityCategory { .. }
        )
    });
    for statement in [
        Statement::Category(name("c1")),
        Statement::CategoryOrder(list(&["c0", "c1"])),
        Statement::SensitivityCategory {
            sensitivity: name("s0"),
            categories: Categories::Run {
                first: name("c1"),
                last: name("c0"),
            },
        },
    ] {
        policy.insert(reason("backwards"), statement);
    }
    let refusals = refusals(&policy);
    assert!(
        refusals.refusals().iter().any(
            |refusal| matches!(refusal, Refusal::Backwards { first, .. } if *first == name("c1"))
        ),
        "{}",
        atomos_error::said(&refusals)
    );
}
