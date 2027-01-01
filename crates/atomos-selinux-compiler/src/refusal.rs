// SPDX-License-Identifier: Apache-2.0

//! Why a policy is refused: each refusal names the statements it is about
//! by their text and the reasons they are in the policy for (decision
//! 0411, rule 3), so that a person sees which item of the base or which
//! field of which program's description to change.

use std::fmt;

use atomos_selinux_policy::{Name, ObjectName, Reason, Statement};

/// A statement of the policy as a refusal names it: its text, and every
/// reason the policy holds it for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    /// The statement.
    pub statement: Statement,
    /// The reasons it is in the policy for, in their order; at least one.
    pub reasons: Vec<Reason>,
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reasons: Vec<String> = self
            .reasons
            .iter()
            .map(|reason| format!("\"{}\"", reason.text()))
            .collect();
        write!(
            formatter,
            "`{}` (for {})",
            self.statement.text(),
            reasons.join(" and ")
        )
    }
}

/// What a place of a statement names: the symbol table CIL looks the name
/// up in, and what it takes from there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Wanted {
    /// A type, never an attribute: a context's type, a transition's result.
    Type,
    /// A type or a type attribute: a rule's source and target, a member.
    TypeOrAttribute,
    /// A type attribute: what `typeattributeset` gives members.
    Attribute,
    /// A role.
    Role,
    /// An `SELinux` user.
    User,
    /// A class.
    Class,
    /// A common.
    Common,
    /// An initial security identifier.
    Sid,
    /// A sensitivity.
    Sensitivity,
    /// A category.
    Category,
}

impl Wanted {
    /// What it is, as a person names it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Type => "type",
            Self::TypeOrAttribute => "type or type attribute",
            Self::Attribute => "type attribute",
            Self::Role => "role",
            Self::User => "SELinux user",
            Self::Class => "class",
            Self::Common => "common",
            Self::Sid => "initial security identifier",
            Self::Sensitivity => "sensitivity",
            Self::Category => "category",
        }
    }
}

/// The order statements, each of which a policy states once and which
/// names every name of its kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Order {
    /// `classorder`.
    Classes,
    /// `sidorder`.
    Sids,
    /// `sensitivityorder`.
    Sensitivities,
    /// `categoryorder`.
    Categories,
}

impl Order {
    /// Every order, in the order of [`Order`].
    pub const ALL: [Self; 4] = [
        Self::Classes,
        Self::Sids,
        Self::Sensitivities,
        Self::Categories,
    ];

    /// The word CIL writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Classes => "classorder",
            Self::Sids => "sidorder",
            Self::Sensitivities => "sensitivityorder",
            Self::Categories => "categoryorder",
        }
    }

    /// What it orders.
    #[must_use]
    pub fn orders(self) -> Wanted {
        match self {
            Self::Classes => Wanted::Class,
            Self::Sids => Wanted::Sid,
            Self::Sensitivities => Wanted::Sensitivity,
            Self::Categories => Wanted::Category,
        }
    }
}

/// A neverallow a grant breaks: both rules, and what of it the grant gives.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Violation {
    /// The neverallow.
    pub neverallow: Origin,
    /// The `allow` that grants what it forbids.
    pub allow: Origin,
    /// The permissions both name.
    pub permissions: Vec<Name>,
    /// Each pair of a source type and a target type the grant reaches and
    /// the neverallow forbids, in their order; at least one.
    pub pairs: Vec<(Name, Name)>,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let permissions: Vec<&str> = self.permissions.iter().map(Name::text).collect();
        let first = self
            .pairs
            .first()
            .map_or_default(|(source, target)| format!(" to {source} on {target}"));
        let more = match self.pairs.len().saturating_sub(1) {
            0 => String::new(),
            more => format!(" and to {more} more pairs of types"),
        };
        write!(
            formatter,
            "the neverallow {} is broken by {}: it grants {}{first}{more}: take the grant away, \
             or give its domain a case the neverallow names",
            self.neverallow,
            self.allow,
            permissions.join(" ")
        )
    }
}

atomos_error::error! {
    /// One thing a policy holds that CIL would not compile, or that breaks
    /// one of its own neverallows.
    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub enum Refusal {
        /// A name no statement declares where it is named.
        #[error(
            "`{name}` is no {wanted} the policy declares, named by {by}: declare it, or name \
             one it declares",
            wanted = wanted.word()
        )]
        Undeclared {
            /// The name.
            name: Name,
            /// What the place takes.
            wanted: Wanted,
            /// The statement that names it.
            by: Origin,
        },
        /// A type attribute named where only a type may stand.
        #[error("`{name}` is a type attribute, named by {by} where a type must stand: name a type")]
        AttributeForType {
            /// The attribute.
            name: Name,
            /// The statement that names it.
            by: Origin,
        },
        /// A type named where only a type attribute may stand: the attribute
        /// `typeattributeset` gives members.
        #[error(
            "`{name}` is a type, named by {by} where a type attribute must stand: name an attribute"
        )]
        TypeForAttribute {
            /// The type.
            name: Name,
            /// The statement that names it.
            by: Origin,
        },
        /// A name declared twice in one of CIL's symbol tables: as a type
        /// and as an attribute, or as two values of one kind.
        #[error("`{name}` is declared by {first} and again by {second}: declare it once")]
        Redeclared {
            /// The name.
            name: Name,
            /// The first declaration.
            first: Origin,
            /// The second, which differs.
            second: Origin,
        },
        /// An order stated by two statements.
        #[error("the {order} is stated by {first} and again by {second}: state it once", order = order.word())]
        OrderTwice {
            /// Which order.
            order: Order,
            /// The first statement.
            first: Origin,
            /// The second.
            second: Origin,
        },
        /// A declared name its order leaves out, or an order that is missing.
        #[error(
            "the {wanted} `{name}` is in no {order}: name it in the {order}",
            wanted = order.orders().word(),
            order = order.word()
        )]
        Unordered {
            /// Which order.
            order: Order,
            /// The name it leaves out.
            name: Name,
        },
        /// A permission its class does not have.
        #[error(
            "`{permission}` is no permission of the class `{class}`, named by {by}: name one of \
             its own or of its common"
        )]
        NotOfClass {
            /// The permission.
            permission: Name,
            /// The class.
            class: Name,
            /// The statement that names it.
            by: Origin,
        },
        /// A class whose own and common permissions are more than an access
        /// vector's bits.
        #[error(
            "the class `{class}` has {count} permissions of its own and of its common together: \
             at most 32"
        )]
        Permissions {
            /// The class.
            class: Name,
            /// Its own and its common's, counted together.
            count: usize,
        },
        /// Attributes that are members of one another, round.
        #[error(
            "the type attributes {} hold one another round: take one membership away", names(.0)
        )]
        Cycle(Vec<Name>),
        /// A context whose role its user may not hold.
        #[error("the role `{role}` is no role of the user `{user}`, in {by}: give the user the role")]
        RoleOfUser {
            /// The user.
            user: Name,
            /// The role.
            role: Name,
            /// The statement whose context it is.
            by: Origin,
        },
        /// A context whose type its role may not hold.
        #[error("the type `{kind}` is no type of the role `{role}`, in {by}: give the role the type")]
        TypeOfRole {
            /// The role.
            role: Name,
            /// The type.
            kind: Name,
            /// The statement whose context it is.
            by: Origin,
        },
        /// A user with no default level or no range: a policy is MLS.
        #[error(
            "the user `{user}` has no {missing}: state its `userlevel` and its `userrange`",
            missing = if *level { "default level" } else { "range" }
        )]
        Unlevelled {
            /// The user.
            user: Name,
            /// Whether its default level is what it lacks; else its range.
            level: bool,
        },
        /// A category in a level whose sensitivity may not hold it.
        #[error(
            "the category `{category}` is no category the sensitivity `{sensitivity}` may hold, \
             in {by}: give it to the sensitivity by `sensitivitycategory`, or take it from the level"
        )]
        CategoryOfSensitivity {
            /// The category.
            category: Name,
            /// The sensitivity.
            sensitivity: Name,
            /// The statement whose level it is.
            by: Origin,
        },
        /// A run of categories backwards in the category order.
        #[error(
            "the categories `{first}` to `{last}` run backwards in the category order, in {by}: \
             name the earlier first"
        )]
        Backwards {
            /// The run's first category.
            first: Name,
            /// Its last.
            last: Name,
            /// The statement that names the run.
            by: Origin,
        },
        /// A range whose high level does not dominate its low.
        #[error(
            "a range in {by} has a high level that does not dominate its low: raise the high \
             level, or lower the low"
        )]
        Undominated {
            /// The statement whose range it is.
            by: Origin,
        },
        /// A context's range, or a default level, outside its user's range.
        #[error(
            "{by} reaches outside the range of the user `{user}`: keep it inside, or widen the \
             user's range"
        )]
        OutsideUser {
            /// The user.
            user: Name,
            /// The statement.
            by: Origin,
        },
        /// A policy whose rules grant nothing: the kernel's table of rules
        /// would be empty.
        #[error(
            "the policy's rules reach no pair of types: grant at least one access by an `allow` \
             whose source and target hold types"
        )]
        NoRule,
        /// A permission a class holds of its own and of its common.
        #[error("the class `{class}` holds `{permission}` of its own and of its common: hold it once")]
        PermissionTwice {
            /// The class.
            class: Name,
            /// The permission.
            permission: Name,
        },
        /// A policy with no initial security identifier.
        #[error("the policy declares no initial security identifier: declare at least the kernel's")]
        NoSid,
        /// Two transitions that reach one source type, target type and class
        /// -- and object name -- and give it different types or ranges.
        #[error(
            "{first} and {second} give `{domain}` on `{target}` for the class `{class}`{named} \
             different {given}: keep one of them",
            named = object_named(object.as_ref()),
            given = if *range { "ranges" } else { "types" }
        )]
        Conflicting {
            /// The first transition.
            first: Origin,
            /// The second, which gives otherwise.
            second: Origin,
            /// The first source type where they meet: the domain that
            /// creates, or execs. (A field `source` is an error's cause to
            /// `thiserror`.)
            domain: Name,
            /// Its target type there.
            target: Name,
            /// The class.
            class: Name,
            /// The new object's name, for transitions by name.
            object: Option<ObjectName>,
            /// Whether they are range transitions; else type transitions.
            range: bool,
        },
        /// A grant a neverallow forbids.
        #[error("{0}")]
        NeverAllowed(Violation),
    }
}

/// The names, as a refusal lists them.
fn names(names: &[Name]) -> String {
    let quoted: Vec<String> = names.iter().map(|name| format!("`{name}`")).collect();
    quoted.join(", ")
}

/// The name a transition by name names, as a refusal says it.
fn object_named(object: Option<&ObjectName>) -> String {
    object.map_or_default(|object| format!(" by the name \"{}\"", object.text()))
}

atomos_error::error! {
    /// Everything a policy is refused for, at least one refusal, in their
    /// order: a build names all it found, not the first alone.
    #[error("{}", listed(.0))]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusals(Vec<Refusal>);
}

impl Refusals {
    /// The refusals, sorted; none is no refusal at all.
    pub(crate) fn of(mut refusals: Vec<Refusal>) -> Option<Self> {
        refusals.sort();
        refusals.dedup();
        (!refusals.is_empty()).then_some(Self(refusals))
    }

    /// Each refusal, in their order.
    #[must_use]
    pub fn refusals(&self) -> &[Refusal] {
        &self.0
    }
}

/// The refusals, counted and each on a line of its own.
fn listed(refusals: &[Refusal]) -> String {
    let count = refusals.len();
    let mut said = format!(
        "the policy is refused for {count} {}:",
        if count == 1 { "reason" } else { "reasons" }
    );
    for refusal in refusals {
        said.push_str("\n- ");
        said.push_str(&refusal.to_string());
    }
    said
}
