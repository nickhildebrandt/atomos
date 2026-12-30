// SPDX-License-Identifier: Apache-2.0

//! The print and the reader together, over policies drawn from every
//! statement of the model: every policy reads back from its text as
//! itself, and any text is read to a policy or a refusal inside it, never a
//! panic.

use atomos_selinux_policy::{
    Access, Capability, Categories, Constraint, Context, FileKind, FilePattern, FileSystemName,
    FileSystemPath, Labelling, Level, LevelPair, MOST_NESTING, MOST_PERMISSIONS, Membership, Name,
    NameList, NameSet, ObjectName, Operand, Permissions, Phrase, Policy, Ports, Protocol, Range,
    Reason, Relation, Statement, Subject, Target, Transition,
};
use atomos_text_location::Lines;
use proptest::prelude::*;

fn any_name() -> impl Strategy<Value = Name> {
    "[a-z][a-z0-9_-]{0,5}".prop_filter_map("a reserved word", |text| Name::new(&text).ok())
}

fn any_names() -> impl Strategy<Value = Vec<Name>> {
    proptest::collection::btree_set(any_name(), 1..4).prop_map(|names| names.into_iter().collect())
}

fn any_name_set() -> impl Strategy<Value = NameSet> {
    any_names().prop_map(|names| NameSet::new(names).expect("at least one"))
}

/// Names each once, in an order drawn apart from theirs.
fn any_name_list() -> impl Strategy<Value = NameList> {
    any_names()
        .prop_shuffle()
        .prop_map(|names| NameList::new(names).expect("at least one, each once"))
}

fn any_categories() -> impl Strategy<Value = Categories> {
    prop_oneof![
        any_name_set().prop_map(Categories::Each),
        (any_name(), any_name()).prop_map(|(first, last)| Categories::Run { first, last }),
    ]
}

fn any_level() -> impl Strategy<Value = Level> {
    (any_name(), proptest::option::of(any_categories())).prop_map(|(sensitivity, categories)| {
        Level {
            sensitivity,
            categories,
        }
    })
}

fn any_range() -> impl Strategy<Value = Range> {
    (any_level(), any_level()).prop_map(|(low, high)| Range { low, high })
}

fn any_context() -> impl Strategy<Value = Context> {
    (any_name(), any_name(), any_name(), any_range()).prop_map(|(user, role, kind, range)| {
        Context {
            user,
            role,
            kind,
            range,
        }
    })
}

fn any_target() -> impl Strategy<Value = Target> {
    prop_oneof![any_name().prop_map(Target::Named), Just(Target::Itself)]
}

/// Permissions of one to [`MOST_PERMISSIONS`] names.
fn any_permissions() -> impl Strategy<Value = Permissions> {
    proptest::collection::btree_set(any_name(), 1..=MOST_PERMISSIONS)
        .prop_map(|names| names.into_iter().collect::<Vec<_>>())
        .prop_shuffle()
        .prop_map(|names| {
            Permissions::new(NameList::new(names).expect("each once")).expect("few enough")
        })
}

fn any_file_system() -> impl Strategy<Value = FileSystemName> {
    "[a-z0-9][a-z0-9._-]{0,6}".prop_map(|text| FileSystemName::new(&text).expect("a name"))
}

fn any_reason() -> impl Strategy<Value = Reason> {
    let phrase = || any_printable().prop_filter_map("no phrase", |text| Phrase::new(&text).ok());
    prop_oneof![
        phrase().prop_map(Reason::Base),
        (any_name(), phrase()).prop_map(|(program, field)| Reason::Program { program, field }),
    ]
}

/// Printable ASCII but the double quote: what a quoted string or a reason
/// may hold.
fn any_printable() -> impl Strategy<Value = String> {
    "[ -!#-~]{0,12}"
}

fn any_constraint<O: Operand + 'static>() -> impl Strategy<Value = Constraint<O>> {
    let leaf = prop_oneof![
        (
            proptest::sample::select(Relation::ALL.to_vec()),
            proptest::sample::select(LevelPair::ALL.to_vec())
        )
            .prop_map(|(relation, pair)| Constraint::levels(relation, pair)),
        (
            proptest::sample::select(O::all().to_vec()),
            proptest::sample::select(vec![Membership::Among, Membership::NotAmong]),
            any_name_set()
        )
            .prop_map(|(operand, membership, types)| Constraint::types(operand, membership, types)),
    ];
    leaf.prop_recursive(
        u32::try_from(MOST_NESTING - 1).expect("small"),
        24,
        2,
        |inner| {
            prop_oneof![
                (inner.clone(), inner.clone()).prop_filter_map("too deep", |(left, right)| {
                    Constraint::and(left, right).ok()
                }),
                (inner.clone(), inner.clone()).prop_filter_map("too deep", |(left, right)| {
                    Constraint::or(left, right).ok()
                }),
                inner.prop_filter_map("too deep", |only| Constraint::negation(only).ok()),
            ]
        },
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "one strategy for each of the 31 variants"
)]
fn any_statement() -> impl Strategy<Value = Statement> {
    let declarations = prop_oneof![
        (any_name(), proptest::option::of(any_permissions()))
            .prop_map(|(name, permissions)| Statement::Class { name, permissions }),
        (any_name(), any_permissions())
            .prop_map(|(name, permissions)| Statement::Common { name, permissions }),
        (any_name(), any_name())
            .prop_map(|(class, common)| Statement::ClassCommon { class, common }),
        any_name_list().prop_map(Statement::ClassOrder),
        any_name().prop_map(Statement::Sid),
        any_name_list().prop_map(Statement::SidOrder),
        (any_name(), any_context())
            .prop_map(|(sid, context)| Statement::SidContext { sid, context }),
        proptest::sample::select(Capability::ALL.to_vec()).prop_map(Statement::PolicyCapability),
        any_name().prop_map(Statement::Type),
        any_name().prop_map(Statement::TypeAttribute),
        (any_name(), any_name_set())
            .prop_map(|(attribute, members)| Statement::TypeAttributeSet { attribute, members }),
        any_name().prop_map(Statement::Role),
        (any_name(), any_name()).prop_map(|(role, kind)| Statement::RoleType { role, kind }),
        any_name().prop_map(Statement::User),
        (any_name(), any_name()).prop_map(|(user, role)| Statement::UserRole { user, role }),
        (any_name(), any_level()).prop_map(|(user, level)| Statement::UserLevel { user, level }),
        (any_name(), any_range()).prop_map(|(user, range)| Statement::UserRange { user, range }),
    ];
    let levels = prop_oneof![
        any_name().prop_map(Statement::Sensitivity),
        any_name_list().prop_map(Statement::SensitivityOrder),
        any_name().prop_map(Statement::Category),
        any_name_list().prop_map(Statement::CategoryOrder),
        (any_name(), any_categories()).prop_map(|(sensitivity, categories)| {
            Statement::SensitivityCategory {
                sensitivity,
                categories,
            }
        }),
    ];
    let rules = prop_oneof![
        (
            proptest::sample::select(Access::ALL.to_vec()),
            any_name(),
            any_target(),
            any_name(),
            any_name_set()
        )
            .prop_map(
                |(access, source, target, class, permissions)| Statement::Access {
                    access,
                    source,
                    target,
                    class,
                    permissions,
                }
            ),
        (
            any_name(),
            any_target(),
            any_name(),
            proptest::option::of(
                any_printable()
                    .prop_filter_map("no object name", |text| ObjectName::new(&text).ok())
            ),
            any_name()
        )
            .prop_map(|(source, target, class, object, result)| {
                Statement::TypeTransition {
                    source,
                    target,
                    class,
                    object,
                    result,
                }
            }),
        (any_name(), any_name(), any_name(), any_range()).prop_map(
            |(source, target, class, range)| {
                Statement::RangeTransition {
                    source,
                    target,
                    class,
                    range,
                }
            }
        ),
        (any_name(), any_name_set(), any_constraint::<Subject>()).prop_map(
            |(class, permissions, constraint)| Statement::MlsConstrain {
                class,
                permissions,
                constraint,
            }
        ),
        (any_name(), any_constraint::<Transition>()).prop_map(|(class, constraint)| {
            Statement::MlsValidateTransition { class, constraint }
        }),
    ];
    let labels = prop_oneof![
        (
            any_printable()
                .prop_filter_map("no pattern", |text| FilePattern::new(&format!("/{text}"))
                    .ok()),
            proptest::sample::select(FileKind::ALL.to_vec()),
            any_context()
        )
            .prop_map(|(pattern, kind, context)| Statement::FileContext {
                pattern,
                kind,
                context,
            }),
        (
            proptest::sample::select(Labelling::ALL.to_vec()),
            any_file_system(),
            any_context()
        )
            .prop_map(
                |(labelling, file_system, context)| Statement::FileSystemUse {
                    labelling,
                    file_system,
                    context,
                }
            ),
        (
            any_file_system(),
            any_printable()
                .prop_filter_map("no path", |text| FileSystemPath::new(&format!("/{text}"))
                    .ok()),
            proptest::sample::select(FileKind::ALL.to_vec()),
            any_context()
        )
            .prop_map(|(file_system, path, kind, context)| {
                Statement::GenericFileSystemContext {
                    file_system,
                    path,
                    kind,
                    context,
                }
            }),
        (
            proptest::sample::select(Protocol::ALL.to_vec()),
            any::<(u16, u16)>(),
            any_context()
        )
            .prop_map(|(protocol, (one, other), context)| Statement::PortContext {
                protocol,
                ports: Ports::range(one.min(other), one.max(other)).expect("forwards"),
                context,
            }),
    ];
    prop_oneof![declarations, levels, rules, labels]
}

fn any_policy() -> impl Strategy<Value = Policy> {
    proptest::collection::vec(
        (
            any_reason(),
            proptest::collection::vec(any_statement(), 1..5),
        ),
        0..4,
    )
    .prop_map(|parts| {
        let mut policy = Policy::new();
        for (reason, statements) in parts {
            for statement in statements {
                policy.insert(reason.clone(), statement);
            }
        }
        policy
    })
}

/// Text that is mostly CIL: its words, its punctuation, and some that is
/// not.
fn any_cil_like() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        proptest::sample::select(vec![
            "(",
            ")",
            " ",
            "\n",
            "; the base: why\n",
            "; unbound: places.state\n",
            "\"",
            "type",
            "allow",
            "a",
            "self",
            "(file (read))",
            "1",
            "\u{e9}",
            "\\",
            "\r",
        ]),
        0..40,
    )
    .prop_map(|pieces| pieces.concat())
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: M4.311. Technique: property. Oracle: relation (the
    /// reader is the print's inverse).
    #[test]
    fn every_policy_reads_back_from_its_text_as_itself(policy in any_policy()) {
        let text = policy.text();
        let read = Policy::read(&text);
        prop_assert_eq!(read.as_ref(), Ok(&policy), "{}", text);
    }

    /// Verifies: M4.311. Technique: property. Oracle: invariant (a text
    /// accepted prints as itself; a refusal names a place inside it).
    #[test]
    fn any_text_is_read_to_itself_or_refused_inside_it(
        text in prop_oneof![any::<String>(), any_cil_like()]
    ) {
        match Policy::read(&text) {
            Ok(policy) => prop_assert_eq!(policy.text(), text),
            Err(error) => {
                // Every line feed and carriage return may end a line.
                let ends = text.matches(['\n', '\r']).count();
                let lines = u64::try_from(ends + 1).expect("small");
                prop_assert!(
                    (1..=lines).contains(&error.at.line()),
                    "refused at line {} of {lines}",
                    error.at.line()
                );
                // The place is a character of the text, or its end, said
                // by its own line and column.
                let offset = error.at.offset();
                prop_assert!(text.is_char_boundary(offset));
                prop_assert_eq!(Lines::of(&text).location(offset), error.at);
            }
        }
    }
}
