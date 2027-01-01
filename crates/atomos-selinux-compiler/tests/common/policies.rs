// SPDX-License-Identifier: Apache-2.0

//! Policies the tests build: the smallest whole policy CIL compiles, and
//! the statements added to it or taken from it.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use atomos_selinux_compiler::{Expanded, Refusals};
use atomos_selinux_policy::{
    Access, Categories, Context, Level, Name, NameList, NameSet, ObjectName, Permissions, Policy,
    Range, Reason, Statement, Target,
};

/// `text` as a name.
pub(crate) fn name(text: &str) -> Name {
    Name::new(text).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// The base's item `item`, as a reason.
pub(crate) fn reason(item: &str) -> Reason {
    Reason::read(&format!("the base: {item}"))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// The names `texts`, as a set.
pub(crate) fn set(texts: &[&str]) -> NameSet {
    NameSet::new(texts.iter().map(|text| name(text)))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// The names `texts`, as a list in their order.
pub(crate) fn list(texts: &[&str]) -> NameList {
    NameList::new(texts.iter().map(|text| name(text)))
        .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

/// A class of its own permissions `texts`.
pub(crate) fn class(class: &str, texts: &[&str]) -> Statement {
    Statement::Class {
        name: name(class),
        permissions: Some(
            Permissions::new(list(texts))
                .unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))),
        ),
    }
}

/// An access rule; a `target` of `self` is each source type itself.
pub(crate) fn rule(
    access: Access,
    source: &str,
    target: &str,
    class: &str,
    permissions: &[&str],
) -> Statement {
    Statement::Access {
        access,
        source: name(source),
        target: if target == "self" {
            Target::Itself
        } else {
            Target::Named(name(target))
        },
        class: name(class),
        permissions: set(permissions),
    }
}

/// A type transition: `source` creating a `class` on `target` (`self`: on
/// itself), by the name `object` where one, gives it `result`.
pub(crate) fn transition(
    source: &str,
    target: &str,
    class: &str,
    object: Option<&str>,
    result: &str,
) -> Statement {
    Statement::TypeTransition {
        source: name(source),
        target: if target == "self" {
            Target::Itself
        } else {
            Target::Named(name(target))
        },
        class: name(class),
        object: object.map(|object| {
            ObjectName::new(object).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
        }),
        result: name(result),
    }
}

/// A range transition of `source` on `kernel_t` for files, to `s0` up to
/// `s0` with `high`'s categories.
pub(crate) fn range_transition(source: &str, high: Option<Categories>) -> Statement {
    Statement::RangeTransition {
        source: name(source),
        target: name("kernel_t"),
        class: name("file"),
        range: Range {
            low: level(&[]),
            high: Level {
                sensitivity: name("s0"),
                categories: high,
            },
        },
    }
}

/// The types `init_t`, `sshd_t` and `unbound_t`, and the attribute
/// `domain` holding `init_t`: what transitions are made of.
pub(crate) fn domains() -> [Statement; 5] {
    [
        Statement::Type(name("init_t")),
        Statement::Type(name("sshd_t")),
        Statement::Type(name("unbound_t")),
        Statement::TypeAttribute(name("domain")),
        Statement::TypeAttributeSet {
            attribute: name("domain"),
            members: set(&["init_t"]),
        },
    ]
}

/// The level `s0`, with the categories `categories` where any.
pub(crate) fn level(categories: &[&str]) -> Level {
    Level {
        sensitivity: name("s0"),
        categories: (!categories.is_empty()).then(|| Categories::Each(set(categories))),
    }
}

/// A context of `user`, `role` and `kind` at `s0`.
pub(crate) fn context(user: &str, role: &str, kind: &str) -> Context {
    Context {
        user: name(user),
        role: name(role),
        kind: name(kind),
        range: Range {
            low: level(&[]),
            high: level(&[]),
        },
    }
}

/// The objects' role given the type `kind`, as CIL asks of every type an
/// object's context names.
pub(crate) fn objects(kind: &str) -> Statement {
    Statement::RoleType {
        role: name("object_r"),
        kind: name(kind),
    }
}

/// The smallest whole policy `secilc` compiles: one class and its order,
/// the kernel's identifier and its context, one sensitivity and one
/// category, one user, the processes' and the objects' role, one type, and
/// one grant.
pub(crate) fn whole() -> Policy {
    let mut policy = Policy::new();
    let the = reason("the smallest whole policy");
    for statement in [
        class("file", &["read", "write", "execute"]),
        Statement::ClassOrder(list(&["file"])),
        Statement::Sid(name("kernel")),
        Statement::SidOrder(list(&["kernel"])),
        Statement::SidContext {
            sid: name("kernel"),
            context: context("system_u", "system_r", "kernel_t"),
        },
        Statement::Sensitivity(name("s0")),
        Statement::SensitivityOrder(list(&["s0"])),
        Statement::Category(name("c0")),
        Statement::CategoryOrder(list(&["c0"])),
        Statement::SensitivityCategory {
            sensitivity: name("s0"),
            categories: Categories::Each(set(&["c0"])),
        },
        Statement::User(name("system_u")),
        Statement::Role(name("system_r")),
        Statement::Role(name("object_r")),
        Statement::UserRole {
            user: name("system_u"),
            role: name("system_r"),
        },
        Statement::UserRole {
            user: name("system_u"),
            role: name("object_r"),
        },
        Statement::UserLevel {
            user: name("system_u"),
            level: level(&[]),
        },
        Statement::UserRange {
            user: name("system_u"),
            range: Range {
                low: level(&[]),
                high: level(&["c0"]),
            },
        },
        Statement::Type(name("kernel_t")),
        Statement::RoleType {
            role: name("system_r"),
            kind: name("kernel_t"),
        },
        objects("kernel_t"),
        rule(Access::Allow, "kernel_t", "self", "file", &["read"]),
    ] {
        policy.insert(the.clone(), statement);
    }
    policy
}

/// What `policy` is refused for.
pub(crate) fn refusals(policy: &Policy) -> Refusals {
    match Expanded::new(policy) {
        Ok(_) => panic!("the policy is compiled"),
        Err(refusals) => refusals,
    }
}

/// [`whole`] with `statements` added, each for the reason `item`.
pub(crate) fn with(item: &str, statements: impl IntoIterator<Item = Statement>) -> Policy {
    let mut policy = whole();
    for statement in statements {
        policy.insert(reason(item), statement);
    }
    policy
}

/// [`whole`] without `statement`.
pub(crate) fn without(statement: &Statement) -> Policy {
    without_all(&whole(), |held| held == statement)
}

/// `policy` without every statement `taken` holds of.
pub(crate) fn without_all(policy: &Policy, taken: impl Fn(&Statement) -> bool) -> Policy {
    let mut kept = Policy::new();
    for (reason, statements) in policy.parts() {
        for held in statements {
            if !taken(held) {
                kept.insert(reason.clone(), held.clone());
            }
        }
    }
    kept
}

/// [`whole`] with a second category, `c1`, after `c0`; `s0` may hold
/// both where `held` says so, else `c0` alone; and `more` added.
pub(crate) fn two_categories(held: bool, more: impl IntoIterator<Item = Statement>) -> Policy {
    let mut policy = without_all(&whole(), |statement| {
        matches!(
            statement,
            Statement::CategoryOrder(_) | Statement::SensitivityCategory { .. }
        )
    });
    let the = reason("a second category");
    for statement in [
        Statement::Category(name("c1")),
        Statement::CategoryOrder(list(&["c0", "c1"])),
        Statement::SensitivityCategory {
            sensitivity: name("s0"),
            categories: Categories::Each(set(if held { &["c0", "c1"] } else { &["c0"] })),
        },
    ]
    .into_iter()
    .chain(more)
    {
        policy.insert(the.clone(), statement);
    }
    policy
}

/// [`whole`] with a second sensitivity, `s1`, above `s0` and holding
/// `c0`; and `more` added.
pub(crate) fn two_sensitivities(more: impl IntoIterator<Item = Statement>) -> Policy {
    let mut policy = without_all(&whole(), |statement| {
        matches!(statement, Statement::SensitivityOrder(_))
    });
    let the = reason("a second sensitivity");
    for statement in [
        Statement::Sensitivity(name("s1")),
        Statement::SensitivityOrder(list(&["s0", "s1"])),
        Statement::SensitivityCategory {
            sensitivity: name("s1"),
            categories: Categories::Each(set(&["c0"])),
        },
    ]
    .into_iter()
    .chain(more)
    {
        policy.insert(the.clone(), statement);
    }
    policy
}
