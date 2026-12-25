// SPDX-License-Identifier: Apache-2.0

//! Migrations: what a module declares of the state it keeps, and how that
//! state moves from one generation to the next (roadmap M16.1;
//! atomos-migrations §2.2, §2.3, §2.10).
//!
//! A migration is data. The module that owns a component declares it, at
//! the version that introduces the new generation, and runs nothing: the
//! planner composes the declarations of a build into a plan, and the
//! executor carries the plan out. One framework for atomos and its modules
//! -- and for a module somebody adds to their own clone of atomos, which
//! declares through the same types: there are no plugins (the owner,
//! 2026-12-23).
//!
//! - [`names`]: the [`Name`]s, identifiers and
//!   [`Generation`](names::Generation)s a declaration writes, each in its
//!   one spelling.
//! - [`rules`]: a component's step rules and mixed-version window, as the
//!   software that holds its state allows ([`Compatibility`]).
//! - [`declaration`]: the [`Migration`] -- trigger, scope, shape, phase,
//!   reversibility, preconditions, steps each with its limit, verification,
//!   impact and failure policy -- held to every rule one declaration can
//!   break.
//! - [`application`]: an application a module wraps, whether it migrates on
//!   start, and how a version change of it runs -- a foreign image's by the
//!   strategy its project writes, with a snapshot first.
//! - [`isolation`]: how a unit leaves a role's service for a migration and
//!   comes back, each role's row declared by the module that owns it.
//! - [`check`]: what only every declaration of a build together shows -- a
//!   gap between generations, a contract before its expand -- found when
//!   the registry is made.
//! - [`canonical`]: the declarations in one text, the same bytes for the
//!   same declarations, which the plan's digest takes in.
//! - [`vector`]: where a build carries each component, and the one reader
//!   of a build's generation vector from what it carries.
//!
//! [`Migrations`] is what one module declares: its components, each with
//! its migrations ([`Component::migration`]), the applications it wraps,
//! and the isolation of each role it owns. A migration is declared of its component, so a module migrates
//! only the state it declares; a declaration that breaks a rule is kept
//! with its refusal and the line, and the registry refuses the build with
//! it ([`check`]), so that a module writes its declarations without a
//! `Result` of its own.

pub mod application;
pub mod canonical;
pub mod check;
pub mod declaration;
pub mod isolation;
pub mod names;
pub mod rules;
pub mod vector;

use std::panic::Location;

use crate::migration::application::Application;
use crate::migration::declaration::{Declaration, Migration, Refusal};
use crate::migration::isolation::Isolation;
use crate::migration::names::Name;
use crate::migration::rules::Compatibility;
use crate::migration::vector::Carrier;

/// A component whose state a module keeps: its name, which is atomos's
/// one name for it, how its generations may follow each other, and its
/// migrations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    /// Its name, unique across every module.
    name: Name,
    /// Its step rules and mixed-version window.
    compatibility: Compatibility,
    /// Where a build carries it, which its generation is read from; none
    /// for a component no image carries.
    carrier: Option<Carrier>,
    /// Its migrations.
    migrations: Vec<Migration>,
    /// The declarations refused, each with the line that wrote it.
    refused: Vec<(Refusal, &'static Location<'static>)>,
    /// Where the module declared it.
    at: &'static Location<'static>,
}

impl Component {
    /// The component `name`, moving by `compatibility`, declared at the
    /// caller's line.
    #[must_use]
    #[track_caller]
    pub fn new(name: Name, compatibility: Compatibility) -> Self {
        Self {
            name,
            compatibility,
            carrier: None,
            migrations: Vec::new(),
            refused: Vec::new(),
            at: Location::caller(),
        }
    }

    /// The same, and the migration `declaration` declares, at the caller's
    /// line -- or its refusal, which the registry says
    /// ([`check::Rule::DeclarationRefused`]).
    #[must_use]
    #[track_caller]
    pub fn migration(mut self, declaration: Declaration) -> Self {
        match Migration::declare(self.name, declaration) {
            Ok(migration) => self.migrations.push(migration),
            Err(refusal) => self.refused.push((refusal, Location::caller())),
        }
        self
    }

    /// The same, carried by `carrier` in every build that lays it: what
    /// its generation is read from ([`vector::Vector::carried`]).
    #[must_use]
    pub fn carried_by(mut self, carrier: Carrier) -> Self {
        self.carrier = Some(carrier);
        self
    }

    /// Its name.
    #[must_use]
    pub fn name(&self) -> Name {
        self.name
    }

    /// Where a build carries it, where one does.
    #[must_use]
    pub fn carrier(&self) -> Option<Carrier> {
        self.carrier
    }

    /// Its step rules and mixed-version window.
    #[must_use]
    pub fn compatibility(&self) -> &Compatibility {
        &self.compatibility
    }

    /// Its migrations, as declared.
    #[must_use]
    pub fn migrations(&self) -> &[Migration] {
        &self.migrations
    }

    /// The declarations refused, each with the line that wrote it.
    #[must_use]
    pub fn refused(&self) -> &[(Refusal, &'static Location<'static>)] {
        &self.refused
    }

    /// The line it was declared at.
    #[must_use]
    pub fn at(&self) -> &'static Location<'static> {
        self.at
    }
}

/// What one module declares: the components it owns, each with its
/// migrations, the applications it wraps, and the isolation of each role
/// it owns.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Migrations {
    /// The components it owns.
    components: Vec<Component>,
    /// The applications it wraps.
    applications: Vec<Application>,
    /// The isolation of each role it owns.
    isolations: Vec<Isolation>,
}

impl Migrations {
    /// Nothing declared: a module that keeps no state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The same, and the component `component`.
    #[must_use]
    pub fn component(mut self, component: Component) -> Self {
        self.components.push(component);
        self
    }

    /// The same, and the application `application`.
    #[must_use]
    pub fn application(mut self, application: Application) -> Self {
        self.applications.push(application);
        self
    }

    /// The same, and the isolation `isolation` of a role it owns.
    #[must_use]
    pub fn isolation(mut self, isolation: Isolation) -> Self {
        self.isolations.push(isolation);
        self
    }

    /// The components, as declared.
    #[must_use]
    pub fn components(&self) -> &[Component] {
        &self.components
    }

    /// The applications, as declared.
    #[must_use]
    pub fn applications(&self) -> &[Application] {
        &self.applications
    }

    /// The isolations of its roles, as declared.
    #[must_use]
    pub fn isolations(&self) -> &[Isolation] {
        &self.isolations
    }
}

#[cfg(test)]
mod tests {
    use super::{Component, Migrations};
    use crate::limit::Limit;
    use crate::migration::application::{Application, Start};
    use crate::migration::declaration::{
        Basis, Check, CostModel, Declaration, FailurePolicy, Impact, MigrationStep, Operation,
        Phase, Refusal, Reversibility, Scope, Shape, Trigger,
    };
    use crate::migration::isolation::{Isolate, Isolation};
    use crate::migration::names::{Generation, Name};
    use crate::migration::rules::Compatibility;

    /// A rolled image hop from `from` to `to`.
    fn hop(from: u32, to: u32) -> Declaration {
        Declaration {
            from: Generation::of(&[from]),
            to: Generation::of(&[to]),
            name: Name::new("hop"),
            trigger: Trigger::Version,
            scope: Scope::Unit,
            shape: Shape::Rolling,
            phase: Phase::Expand,
            reversibility: Reversibility::Checkpointed,
            preconditions: Vec::new(),
            steps: vec![MigrationStep {
                operation: Operation::ImageHop,
                limit: Limit::minutes(20),
            }],
            verification: Vec::new(),
            impact: Impact::Outage(CostModel::new(60, 600, Basis::Modelled)),
            on_failure: FailurePolicy::Revert,
        }
    }

    /// Verifies: REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_keeps_its_migrations_and_each_refused_declaration_with_its_line() {
        // Partition: a declaration admitted, and one refused (backwards).
        let component = Component::new(Name::new("store"), Compatibility::OWN);
        let line = line!() - 1;
        let component = component.migration(hop(1, 2));
        let refused = line!() + 1;
        let component = component.migration(hop(3, 2));
        assert_eq!(component.name(), Name::new("store"));
        assert_eq!(component.compatibility(), &Compatibility::OWN);
        assert_eq!(
            (component.at().file(), component.at().line()),
            (file!(), line)
        );
        assert_eq!(component.migrations().len(), 1);
        assert_eq!(component.migrations()[0].component(), Name::new("store"));
        let (refusal, at) = component.refused()[0];
        assert!(matches!(refusal, Refusal::Backwards { .. }), "{refusal}");
        assert_eq!((at.file(), at.line()), (file!(), refused));
    }

    /// Verifies: REQ-MIGRATIONS-14, REQ-MIGRATIONS-19. Technique: partition. Oracle: specification.
    #[test]
    fn a_module_s_declarations_hold_its_components_applications_and_isolations() {
        let component = Component::new(Name::new("store"), Compatibility::OWN).migration(hop(1, 2));
        let node = Isolation::new(
            Name::new("kubernetes-node"),
            Isolate::Drain,
            Check::Invariant(Name::new("no-evictable-pod-left")),
            Some(Check::Claim(Name::new("node-ready"))),
        );
        let declared = Migrations::new()
            .component(component.clone())
            .application(Application::new(Name::new("wiki"), Start::Plain))
            .isolation(node.clone());
        assert_eq!(declared.components(), std::slice::from_ref(&component));
        assert_eq!(declared.applications()[0].name(), Name::new("wiki"));
        assert_eq!(declared.isolations(), std::slice::from_ref(&node));
        assert_eq!(Migrations::new(), Migrations::default());
    }
}
