// SPDX-License-Identifier: Apache-2.0

//! The policy's one text: CIL as atomos prints it, one spelling for each
//! value.
//!
//! Each reason is a comment line, `; ` and the reason; its statements
//! follow, one to a line, in their order; a blank line stands between two
//! reasons. A name is written bare, a pattern, a path and an object name in
//! double quotes; the types of a constraint always in parentheses, which CIL
//! reads as names where a bare `t2` would be an operand; a range of
//! categories as `(range first last)`; one port bare and a range of ports
//! as `(first last)`; a `genfscon` of every kind of file without its kind.

use std::collections::BTreeSet;

use crate::constraint::{Constraint, Expression, Operand};
use crate::model::{Categories, Context, FileKind, Level, Policy, Ports, Range, Statement, Target};
use crate::name::{Name, NameSet};

/// What a whole policy states before its statements: a class or permission
/// the kernel knows and the policy does not refuses its load
/// (selinuxhardening §1 rule 5), and the policy is MLS (05-cilbinary).
pub const SETTINGS: &str = "(handleunknown reject)\n(mls true)\n";

impl Policy {
    /// The text of this part of a policy, as [`Policy::read`] reads it back.
    #[must_use]
    pub fn text(&self) -> String {
        self.parts()
            .map(|(reason, statements)| part(&reason.text(), statements.iter()))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The text of a whole policy: [`SETTINGS`], a blank line, and its
    /// statements as [`Policy::text`] prints them, but each statement once,
    /// under the first reason that holds it, and a reason left with none
    /// not at all: CIL refuses a name declared twice. What `secilc`, the
    /// oracle, compiles; never read back, as the settings are no statement
    /// of a part.
    #[must_use]
    pub fn whole_text(&self) -> String {
        let mut printed = BTreeSet::new();
        let parts: Vec<String> = self
            .parts()
            .filter_map(|(reason, statements)| {
                let first: Vec<&Statement> = statements
                    .iter()
                    .filter(|statement| printed.insert(*statement))
                    .collect();
                (!first.is_empty()).then(|| part(&reason.text(), first.into_iter()))
            })
            .collect();
        format!("{SETTINGS}\n{}", parts.join("\n"))
    }
}

/// One reason's comment line and its statements' lines.
fn part<'a>(reason: &str, statements: impl Iterator<Item = &'a Statement>) -> String {
    let mut part = format!("; {reason}\n");
    for statement in statements {
        part.push_str(&statement.text());
        part.push('\n');
    }
    part
}

impl Statement {
    /// The statement's one line, without its line feed.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each of the 31 statements, each its line's form"
    )]
    pub fn text(&self) -> String {
        match self {
            Self::Class { name, permissions } => format!(
                "(class {name} ({}))",
                permissions
                    .as_ref()
                    .map_or_else(String::new, |permissions| spaced(permissions.names()))
            ),
            Self::Common { name, permissions } => {
                format!("(common {name} ({}))", spaced(permissions.names()))
            }
            Self::ClassCommon { class, common } => format!("(classcommon {class} {common})"),
            Self::ClassOrder(classes) => format!("(classorder ({}))", spaced(classes.names())),
            Self::Sid(name) => format!("(sid {name})"),
            Self::SidOrder(sids) => format!("(sidorder ({}))", spaced(sids.names())),
            Self::SidContext { sid, context } => {
                format!("(sidcontext {sid} {})", context_text(context))
            }
            Self::PolicyCapability(capability) => format!("(policycap {})", capability.word()),
            Self::Type(name) => format!("(type {name})"),
            Self::TypeAttribute(name) => format!("(typeattribute {name})"),
            Self::TypeAttributeSet { attribute, members } => {
                format!("(typeattributeset {attribute} ({}))", set(members))
            }
            Self::Role(name) => format!("(role {name})"),
            Self::RoleType { role, kind } => format!("(roletype {role} {kind})"),
            Self::User(name) => format!("(user {name})"),
            Self::UserRole { user, role } => format!("(userrole {user} {role})"),
            Self::UserLevel { user, level } => format!("(userlevel {user} {})", level_text(level)),
            Self::UserRange { user, range } => format!("(userrange {user} {})", range_text(range)),
            Self::Sensitivity(name) => format!("(sensitivity {name})"),
            Self::SensitivityOrder(names) => {
                format!("(sensitivityorder ({}))", spaced(names.names()))
            }
            Self::Category(name) => format!("(category {name})"),
            Self::CategoryOrder(names) => format!("(categoryorder ({}))", spaced(names.names())),
            Self::SensitivityCategory {
                sensitivity,
                categories,
            } => format!(
                "(sensitivitycategory {sensitivity} {})",
                categories_text(categories)
            ),
            Self::Access {
                access,
                source,
                target,
                class,
                permissions,
            } => format!(
                "({} {source} {} ({class} ({})))",
                access.word(),
                target_text(target),
                set(permissions)
            ),
            Self::TypeTransition {
                source,
                target,
                class,
                object,
                result,
            } => match object {
                Some(object) => format!(
                    "(typetransition {source} {} {class} \"{}\" {result})",
                    target_text(target),
                    object.text()
                ),
                None => format!(
                    "(typetransition {source} {} {class} {result})",
                    target_text(target)
                ),
            },
            Self::RangeTransition {
                source,
                target,
                class,
                range,
            } => format!(
                "(rangetransition {source} {target} {class} {})",
                range_text(range)
            ),
            Self::MlsConstrain {
                class,
                permissions,
                constraint,
            } => format!(
                "(mlsconstrain ({class} ({})) {})",
                set(permissions),
                constraint_text(constraint)
            ),
            Self::MlsValidateTransition { class, constraint } => {
                format!("(mlsvalidatetrans {class} {})", constraint_text(constraint))
            }
            Self::FileContext {
                pattern,
                kind,
                context,
            } => format!(
                "(filecon \"{}\" {} {})",
                pattern.text(),
                kind.word(),
                context_text(context)
            ),
            Self::FileSystemUse {
                labelling,
                file_system,
                context,
            } => format!(
                "(fsuse {} {file_system} {})",
                labelling.word(),
                context_text(context)
            ),
            Self::GenericFileSystemContext {
                file_system,
                path,
                kind,
                context,
            } => match kind {
                FileKind::Any => format!(
                    "(genfscon {file_system} \"{}\" {})",
                    path.text(),
                    context_text(context)
                ),
                kind => format!(
                    "(genfscon {file_system} \"{}\" {} {})",
                    path.text(),
                    kind.word(),
                    context_text(context)
                ),
            },
            Self::PortContext {
                protocol,
                ports,
                context,
            } => format!(
                "(portcon {} {} {})",
                protocol.word(),
                ports_text(*ports),
                context_text(context)
            ),
        }
    }
}

/// Names in their order, a blank between two.
fn spaced(names: &[Name]) -> String {
    names.iter().map(Name::text).collect::<Vec<_>>().join(" ")
}

/// A set's names in their order, a blank between two.
fn set(names: &NameSet) -> String {
    names.iter().map(Name::text).collect::<Vec<_>>().join(" ")
}

fn target_text(target: &Target) -> String {
    match target {
        Target::Named(name) => name.text().to_owned(),
        Target::Itself => "self".to_owned(),
    }
}

fn categories_text(categories: &Categories) -> String {
    match categories {
        Categories::Each(names) => format!("({})", set(names)),
        Categories::Run { first, last } => format!("(range {first} {last})"),
    }
}

fn level_text(level: &Level) -> String {
    match &level.categories {
        Some(categories) => format!("({} {})", level.sensitivity, categories_text(categories)),
        None => format!("({})", level.sensitivity),
    }
}

fn range_text(range: &Range) -> String {
    format!("({} {})", level_text(&range.low), level_text(&range.high))
}

fn context_text(context: &Context) -> String {
    format!(
        "({} {} {} {})",
        context.user,
        context.role,
        context.kind,
        range_text(&context.range)
    )
}

fn ports_text(ports: Ports) -> String {
    if ports.first() == ports.last() {
        ports.first().to_string()
    } else {
        format!("({} {})", ports.first(), ports.last())
    }
}

fn constraint_text<O: Operand>(constraint: &Constraint<O>) -> String {
    match constraint.expression() {
        Expression::Levels { relation, pair } => {
            let (left, right) = pair.words();
            format!("({} {left} {right})", relation.word())
        }
        Expression::Types {
            operand,
            membership,
            types,
        } => {
            format!(
                "({} {} ({}))",
                membership.word(),
                operand.word(),
                set(types)
            )
        }
        Expression::And(left, right) => {
            format!("(and {} {})", constraint_text(left), constraint_text(right))
        }
        Expression::Or(left, right) => {
            format!("(or {} {})", constraint_text(left), constraint_text(right))
        }
        Expression::Not(inner) => format!("(not {})", constraint_text(inner)),
    }
}
