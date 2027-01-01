// SPDX-License-Identifier: Apache-2.0

//! Names resolved as CIL resolves them (libsepol 3.12.2, `cil_resolve_ast.c`
//! and `cil_verify.c`): every name a statement names is declared, in the
//! symbol table its place looks in; no name is declared twice there; every
//! order names each name of its kind; a class holds at most an access
//! vector's permissions; every user has its level and its range. The model
//! (atomos-selinux-policy) holds each statement alone and checks nothing
//! across statements; what CIL refuses across them is refused here.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use atomos_selinux_policy::{
    Categories, Constraint, Context, Expression, Level, MOST_PERMISSIONS, Name, NameList, NameSet,
    Operand, Policy, Range, Reason, Statement, Target,
};

use crate::refusal::{Order, Origin, Refusal, Wanted};

/// The objects' role, by its name (`CIL_KEY_OBJECT_R`): a policy declares
/// it, gives it to its users and its types as any other role, but a
/// context of it is not held to its user's categories.
pub(crate) const OBJECT_ROLE: &str = "object_r";

/// A name of the types' symbol table, which types and type attributes share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Typed {
    /// A type.
    Type,
    /// A type attribute.
    Attribute,
}

/// The symbol tables of a policy, its statements' reasons, and what its
/// statements say of one another.
pub(crate) struct Symbols<'p> {
    /// Each statement, once, and the reasons it is held for.
    pub(crate) origins: BTreeMap<&'p Statement, Vec<&'p Reason>>,
    /// Types and type attributes.
    pub(crate) types: BTreeMap<&'p Name, Typed>,
    /// Each attribute's named members.
    pub(crate) members: BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    /// Each role's named types and attributes.
    pub(crate) role_types: BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    /// Each user's roles.
    pub(crate) user_roles: BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    /// Each class's permissions, its own and its common's.
    pub(crate) classes: BTreeMap<&'p Name, BTreeSet<&'p Name>>,
    /// Each order, as its one statement lists it.
    pub(crate) orders: BTreeMap<Order, &'p NameList>,
    /// Each user's range.
    pub(crate) user_ranges: BTreeMap<&'p Name, &'p Range>,
    roles: BTreeSet<&'p Name>,
    users: BTreeSet<&'p Name>,
    commons: BTreeSet<&'p Name>,
    sids: BTreeSet<&'p Name>,
    sensitivities: BTreeSet<&'p Name>,
    categories: BTreeSet<&'p Name>,
}

/// The first statement of each name, per table, to say a second one by,
/// and what the classes and commons hold.
#[derive(Default)]
struct Declarations<'p> {
    types: BTreeMap<&'p Name, &'p Statement>,
    classes: BTreeMap<&'p Name, &'p Statement>,
    class_commons: BTreeMap<&'p Name, &'p Statement>,
    commons: BTreeMap<&'p Name, &'p Statement>,
    sid_contexts: BTreeMap<&'p Name, &'p Statement>,
    user_levels: BTreeMap<&'p Name, &'p Statement>,
    user_ranges: BTreeMap<&'p Name, &'p Statement>,
    orders: BTreeMap<Order, &'p Statement>,
    /// Each class's own permissions.
    own: BTreeMap<&'p Name, Vec<&'p Name>>,
    /// Each class's common.
    common_of: BTreeMap<&'p Name, &'p Name>,
    /// Each common's permissions.
    shared: BTreeMap<&'p Name, Vec<&'p Name>>,
}

/// `statement` entered as the first declaring `key` in `table`; the first
/// one where another was there before.
fn enter<'p, K: Ord>(
    table: &mut BTreeMap<K, &'p Statement>,
    key: K,
    statement: &'p Statement,
) -> Option<&'p Statement> {
    match table.entry(key) {
        Entry::Occupied(first) => Some(*first.get()),
        Entry::Vacant(place) => {
            place.insert(statement);
            None
        }
    }
}

impl<'p> Symbols<'p> {
    /// The tables of `policy`, and every refusal of its names.
    pub(crate) fn new(policy: &'p Policy) -> (Self, Vec<Refusal>) {
        let mut origins: BTreeMap<&Statement, Vec<&Reason>> = BTreeMap::new();
        for (reason, statements) in policy.parts() {
            for statement in statements {
                origins.entry(statement).or_default().push(reason);
            }
        }
        let mut symbols = Self {
            origins,
            types: BTreeMap::new(),
            members: BTreeMap::new(),
            role_types: BTreeMap::new(),
            user_roles: BTreeMap::new(),
            classes: BTreeMap::new(),
            orders: BTreeMap::new(),
            user_ranges: BTreeMap::new(),
            roles: BTreeSet::new(),
            users: BTreeSet::new(),
            commons: BTreeSet::new(),
            sids: BTreeSet::new(),
            sensitivities: BTreeSet::new(),
            categories: BTreeSet::new(),
        };
        let mut refusals = Vec::new();
        let mut declarations = Declarations::default();
        let statements: Vec<&Statement> = symbols.origins.keys().copied().collect();
        for statement in &statements {
            refusals.extend(symbols.declare(statement, &mut declarations));
        }
        symbols.permissions(&declarations, &mut refusals);
        for statement in &statements {
            symbols.references(statement, &mut refusals);
        }
        symbols.ordered(&declarations, &mut refusals);
        for user in &symbols.users {
            for (levels, level) in [
                (&declarations.user_levels, true),
                (&declarations.user_ranges, false),
            ] {
                if !levels.contains_key(user) {
                    refusals.push(Refusal::Unlevelled {
                        user: (*user).clone(),
                        level,
                    });
                }
            }
        }
        if symbols.sids.is_empty() {
            refusals.push(Refusal::NoSid);
        }
        (symbols, refusals)
    }

    /// `statement` as a refusal names it.
    pub(crate) fn origin(&self, statement: &Statement) -> Origin {
        Origin {
            statement: statement.clone(),
            reasons: self
                .origins
                .get(statement)
                .map_or_default(|reasons| reasons.iter().map(|reason| (*reason).clone()).collect()),
        }
    }

    /// The refusal of `second`, which declares `name` again where
    /// `first` did.
    fn redeclared(&self, name: &Name, first: &Statement, second: &Statement) -> Refusal {
        Refusal::Redeclared {
            name: name.clone(),
            first: self.origin(first),
            second: self.origin(second),
        }
    }

    /// What `statement` declares, entered in its table; a refusal where
    /// another statement declared it before.
    fn declare(
        &mut self,
        statement: &'p Statement,
        declarations: &mut Declarations<'p>,
    ) -> Option<Refusal> {
        if let Some((order, names)) = ordering(statement) {
            self.orders.entry(order).or_insert(names);
            return enter(&mut declarations.orders, order, statement).map(|first| {
                Refusal::OrderTwice {
                    order,
                    first: self.origin(first),
                    second: self.origin(statement),
                }
            });
        }
        match statement {
            // One table for both: a type is declared before an attribute of
            // its name, in the statements' order, and the attribute is the
            // second declaration.
            Statement::Type(name) | Statement::TypeAttribute(name) => {
                let typed = match statement {
                    Statement::Type(_) => Typed::Type,
                    _ => Typed::Attribute,
                };
                self.types.entry(name).or_insert(typed);
                enter(&mut declarations.types, name, statement)
                    .map(|first| self.redeclared(name, first, statement))
            }
            Statement::Class { name, permissions } => {
                let first = enter(&mut declarations.classes, name, statement);
                if first.is_none() {
                    declarations.own.insert(
                        name,
                        permissions
                            .iter()
                            .flat_map(atomos_selinux_policy::Permissions::names)
                            .collect(),
                    );
                }
                first.map(|first| self.redeclared(name, first, statement))
            }
            Statement::Common { name, permissions } => {
                self.commons.insert(name);
                let first = enter(&mut declarations.commons, name, statement);
                if first.is_none() {
                    declarations
                        .shared
                        .insert(name, permissions.names().iter().collect());
                }
                first.map(|first| self.redeclared(name, first, statement))
            }
            Statement::ClassCommon { class, common } => {
                let first = enter(&mut declarations.class_commons, class, statement);
                if first.is_none() {
                    declarations.common_of.insert(class, common);
                }
                first.map(|first| self.redeclared(class, first, statement))
            }
            Statement::SidContext { sid, .. } => {
                enter(&mut declarations.sid_contexts, sid, statement)
                    .map(|first| self.redeclared(sid, first, statement))
            }
            Statement::UserLevel { user, .. } => {
                enter(&mut declarations.user_levels, user, statement)
                    .map(|first| self.redeclared(user, first, statement))
            }
            Statement::UserRange { user, range } => {
                self.user_ranges.entry(user).or_insert(range);
                enter(&mut declarations.user_ranges, user, statement)
                    .map(|first| self.redeclared(user, first, statement))
            }
            _ => {
                self.note(statement);
                None
            }
        }
    }

    /// What `statement` adds to a table a name may be added to again: an
    /// attribute's members, a role's types, a user's roles, and the names
    /// whose second statement is the first again.
    fn note(&mut self, statement: &'p Statement) {
        match statement {
            Statement::TypeAttributeSet { attribute, members } => {
                self.members
                    .entry(attribute)
                    .or_default()
                    .extend(members.iter());
            }
            Statement::Role(name) => {
                self.roles.insert(name);
            }
            Statement::RoleType { role, kind } => {
                self.role_types.entry(role).or_default().insert(kind);
            }
            Statement::User(name) => {
                self.users.insert(name);
            }
            Statement::UserRole { user, role } => {
                self.user_roles.entry(user).or_default().insert(role);
            }
            Statement::Sid(name) => {
                self.sids.insert(name);
            }
            Statement::Sensitivity(name) => {
                self.sensitivities.insert(name);
            }
            Statement::Category(name) => {
                self.categories.insert(name);
            }
            _ => {}
        }
    }

    /// Each class's permissions, its own and its common's, at most an
    /// access vector's bits and each once.
    fn permissions(&mut self, declarations: &Declarations<'p>, refusals: &mut Vec<Refusal>) {
        for (class, own) in &declarations.own {
            let shared: &[&Name] = declarations
                .common_of
                .get(class)
                .and_then(|common| declarations.shared.get(common))
                .map_or(&[], Vec::as_slice);
            let count = own.len() + shared.len();
            if count > MOST_PERMISSIONS {
                refusals.push(Refusal::Permissions {
                    class: (*class).clone(),
                    count,
                });
            }
            for permission in own.iter().filter(|permission| shared.contains(permission)) {
                refusals.push(Refusal::PermissionTwice {
                    class: (*class).clone(),
                    permission: (*permission).clone(),
                });
            }
            self.classes
                .insert(class, own.iter().chain(shared).copied().collect());
        }
    }

    /// Every order names each declared name of its kind; a kind with
    /// names and no order leaves each of them out.
    fn ordered(&self, declarations: &Declarations<'p>, refusals: &mut Vec<Refusal>) {
        for order in Order::ALL {
            let ordered: BTreeSet<&Name> = declarations
                .orders
                .get(&order)
                .and_then(|statement| ordering(statement))
                .map_or_default(|(_, names)| names.names().iter().collect());
            let declared: Box<dyn Iterator<Item = &&Name>> = match order {
                Order::Classes => Box::new(self.classes.keys()),
                Order::Sids => Box::new(self.sids.iter()),
                Order::Sensitivities => Box::new(self.sensitivities.iter()),
                Order::Categories => Box::new(self.categories.iter()),
            };
            for name in declared {
                if !ordered.contains(*name) {
                    refusals.push(Refusal::Unordered {
                        order,
                        name: (*name).clone(),
                    });
                }
            }
        }
    }

    /// Every name `statement` names, looked up where its place looks.
    fn references(&self, statement: &'p Statement, refusals: &mut Vec<Refusal>) {
        let look = |name: &Name, wanted: Wanted| self.look_up(name, wanted, statement);
        if let Some((order, names)) = ordering(statement) {
            for name in names.names() {
                refusals.extend(look(name, order.orders()));
            }
            return;
        }
        match statement {
            Statement::ClassCommon { class, common } => {
                refusals.extend(look(class, Wanted::Class));
                refusals.extend(look(common, Wanted::Common));
            }
            Statement::SidContext { sid, context } => {
                refusals.extend(look(sid, Wanted::Sid));
                self.context(context, statement, refusals);
            }
            Statement::TypeAttributeSet { attribute, members } => {
                refusals.extend(look(attribute, Wanted::Attribute));
                for member in members.iter() {
                    refusals.extend(look(member, Wanted::TypeOrAttribute));
                }
            }
            Statement::RoleType { role, kind } => {
                refusals.extend(look(role, Wanted::Role));
                refusals.extend(look(kind, Wanted::TypeOrAttribute));
            }
            Statement::UserRole { user, role } => {
                refusals.extend(look(user, Wanted::User));
                refusals.extend(look(role, Wanted::Role));
            }
            Statement::UserLevel { user, level } => {
                refusals.extend(look(user, Wanted::User));
                self.level(level, statement, refusals);
            }
            Statement::UserRange { user, range } => {
                refusals.extend(look(user, Wanted::User));
                self.range(range, statement, refusals);
            }
            Statement::SensitivityCategory {
                sensitivity,
                categories,
            } => {
                refusals.extend(look(sensitivity, Wanted::Sensitivity));
                self.categories(categories, statement, refusals);
            }
            _ => match context_of(statement) {
                Some(context) => self.context(context, statement, refusals),
                None => self.rule_references(statement, refusals),
            },
        }
    }

    /// Every name a rule names: an access rule, a transition, a
    /// constraint.
    fn rule_references(&self, statement: &'p Statement, refusals: &mut Vec<Refusal>) {
        let look = |name: &Name, wanted: Wanted| self.look_up(name, wanted, statement);
        match statement {
            Statement::Access {
                source,
                target,
                class,
                permissions,
                ..
            } => {
                refusals.extend(look(source, Wanted::TypeOrAttribute));
                if let Target::Named(target) = target {
                    refusals.extend(look(target, Wanted::TypeOrAttribute));
                }
                self.class_permissions(class, permissions, statement, refusals);
            }
            Statement::TypeTransition {
                source,
                target,
                class,
                result,
                ..
            } => {
                refusals.extend(look(source, Wanted::TypeOrAttribute));
                if let Target::Named(target) = target {
                    refusals.extend(look(target, Wanted::TypeOrAttribute));
                }
                refusals.extend(look(class, Wanted::Class));
                refusals.extend(look(result, Wanted::Type));
            }
            Statement::RangeTransition {
                source,
                target,
                class,
                range,
            } => {
                refusals.extend(look(source, Wanted::TypeOrAttribute));
                refusals.extend(look(target, Wanted::TypeOrAttribute));
                refusals.extend(look(class, Wanted::Class));
                self.range(range, statement, refusals);
            }
            Statement::MlsConstrain {
                class,
                permissions,
                constraint,
            } => {
                self.class_permissions(class, permissions, statement, refusals);
                self.constraint(constraint, statement, refusals);
            }
            Statement::MlsValidateTransition { class, constraint } => {
                refusals.extend(look(class, Wanted::Class));
                self.constraint(constraint, statement, refusals);
            }
            _ => {}
        }
    }

    /// `name` looked up in the table `wanted` names; a refusal where it
    /// is not there, is an attribute where a type must stand, or a type
    /// where an attribute must.
    fn look_up(&self, name: &Name, wanted: Wanted, statement: &Statement) -> Option<Refusal> {
        let found = match wanted {
            Wanted::Type | Wanted::TypeOrAttribute | Wanted::Attribute => {
                self.types.contains_key(name)
            }
            Wanted::Role => self.roles.contains(name),
            Wanted::User => self.users.contains(name),
            Wanted::Class => self.classes.contains_key(name),
            Wanted::Common => self.commons.contains(name),
            Wanted::Sid => self.sids.contains(name),
            Wanted::Sensitivity => self.sensitivities.contains(name),
            Wanted::Category => self.categories.contains(name),
        };
        if !found {
            return Some(Refusal::Undeclared {
                name: name.clone(),
                wanted,
                by: self.origin(statement),
            });
        }
        match (wanted, self.types.get(name)) {
            (Wanted::Type, Some(Typed::Attribute)) => Some(Refusal::AttributeForType {
                name: name.clone(),
                by: self.origin(statement),
            }),
            (Wanted::Attribute, Some(Typed::Type)) => Some(Refusal::TypeForAttribute {
                name: name.clone(),
                by: self.origin(statement),
            }),
            _ => None,
        }
    }

    /// A class and permissions of it.
    fn class_permissions(
        &self,
        class: &Name,
        permissions: &NameSet,
        statement: &Statement,
        refusals: &mut Vec<Refusal>,
    ) {
        let Some(own) = self.classes.get(class) else {
            refusals.extend(self.look_up(class, Wanted::Class, statement));
            return;
        };
        for permission in permissions.iter() {
            if !own.contains(permission) {
                refusals.push(Refusal::NotOfClass {
                    permission: permission.clone(),
                    class: class.clone(),
                    by: self.origin(statement),
                });
            }
        }
    }

    /// A context's user, role, type and range.
    fn context(&self, context: &Context, statement: &Statement, refusals: &mut Vec<Refusal>) {
        for (name, wanted) in [
            (&context.user, Wanted::User),
            (&context.role, Wanted::Role),
            (&context.kind, Wanted::Type),
        ] {
            refusals.extend(self.look_up(name, wanted, statement));
        }
        self.range(&context.range, statement, refusals);
    }

    /// A range's two levels.
    fn range(&self, range: &Range, statement: &Statement, refusals: &mut Vec<Refusal>) {
        self.level(&range.low, statement, refusals);
        self.level(&range.high, statement, refusals);
    }

    /// A level's sensitivity and categories.
    fn level(&self, level: &Level, statement: &Statement, refusals: &mut Vec<Refusal>) {
        refusals.extend(self.look_up(&level.sensitivity, Wanted::Sensitivity, statement));
        if let Some(categories) = &level.categories {
            self.categories(categories, statement, refusals);
        }
    }

    /// Categories, named or a run.
    fn categories(
        &self,
        categories: &Categories,
        statement: &Statement,
        refusals: &mut Vec<Refusal>,
    ) {
        let named: Vec<&Name> = match categories {
            Categories::Each(names) => names.iter().collect(),
            Categories::Run { first, last } => vec![first, last],
        };
        for name in named {
            refusals.extend(self.look_up(name, Wanted::Category, statement));
        }
    }

    /// The types and attributes a constraint names.
    fn constraint<O: Operand>(
        &self,
        constraint: &Constraint<O>,
        statement: &Statement,
        refusals: &mut Vec<Refusal>,
    ) {
        match constraint.expression() {
            Expression::Levels { .. } => {}
            Expression::Types { types, .. } => {
                for name in types.iter() {
                    refusals.extend(self.look_up(name, Wanted::TypeOrAttribute, statement));
                }
            }
            Expression::And(left, right) | Expression::Or(left, right) => {
                self.constraint(left, statement, refusals);
                self.constraint(right, statement, refusals);
            }
            Expression::Not(inner) => self.constraint(inner, statement, refusals),
        }
    }
}

/// The order an order statement states, and its names; none for any
/// other statement.
fn ordering(statement: &Statement) -> Option<(Order, &NameList)> {
    match statement {
        Statement::ClassOrder(names) => Some((Order::Classes, names)),
        Statement::SidOrder(names) => Some((Order::Sids, names)),
        Statement::SensitivityOrder(names) => Some((Order::Sensitivities, names)),
        Statement::CategoryOrder(names) => Some((Order::Categories, names)),
        _ => None,
    }
}

/// The context a labelling statement gives; none for any other statement.
pub(crate) fn context_of(statement: &Statement) -> Option<&Context> {
    match statement {
        Statement::SidContext { context, .. }
        | Statement::FileContext { context, .. }
        | Statement::FileSystemUse { context, .. }
        | Statement::GenericFileSystemContext { context, .. }
        | Statement::PortContext { context, .. } => Some(context),
        _ => None,
    }
}
