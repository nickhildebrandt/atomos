// SPDX-License-Identifier: Apache-2.0

//! What only every declaration of a build together shows (atomos-migrations
//! §2.3, the configuration principles' protective rules checked
//! project-wide): each a [`Finding`] with its rule's identifier, at the line
//! that declared it, one finding for each cause.
//!
//! The registry refuses a build whose modules' declarations raise any, as
//! it refuses modules whose `after` lists go round: `atomos validate` and
//! `atomos build` both stop at it, naming the line. Like those, a finding
//! is about atomos's code, never about a project's configuration, so no
//! configuration acknowledges it.
//!
//! - [`Rule::ComponentDeclaredTwice`]: a component is owned by one module.
//! - [`Rule::RoleDeclaredTwice`]: a role's isolation is declared once.
//! - [`Rule::MigrationDeclaredTwice`]: one migration, one identifier.
//! - [`Rule::EdgeClaimedTwice`]: one migration of a component for each
//!   edge and phase, so that none runs in an order nobody declared.
//! - [`Rule::DeclarationRefused`]: a declaration that breaks a rule of
//!   §2.3 by itself ([`crate::migration::declaration::Refusal`]).
//! - [`Rule::EdgeRefused`]: an edge the component's step rules refuse -- a
//!   one-step component's skip, a step from below a floor, a step to a
//!   denied generation -- which no plan takes.
//! - [`Rule::EdgeMissing`]: from every generation a component's migrations
//!   name, the newest is reached over its declared edges; where not, the
//!   edge that is missing is named, once for every generation stopped
//!   there.
//! - [`Rule::ContractWithoutItsExpand`] and
//!   [`Rule::ContractBeforeItsExpand`]: a contract completes an expand of
//!   its component that runs before it -- at its edge or an earlier one
//!   (the database standard's expand, migrate, contract;
//!   docs/database/access.md).
//! - [`Rule::ApplicationWithoutItsJob`]: an application whose migration on
//!   start is switched off is migrated by a `job.run` its module declares
//!   (rule 6).
//! - [`Rule::ShippedGenerationNotNewest`]: a pinned component ships
//!   the newest generation its declarations name from the first it
//!   shipped, so that a raise of its pin across a generation is refused
//!   until its migration is declared (CONTRIBUTING §13a,
//!   D-20261224-0130-2).
//! - [`Rule::UpstreamWithoutItsClaim`]: every migration of a pinned
//!   component, an upstream's release, names a claim among its checks:
//!   the claim of the machine whose stage-3 test runs the path on data of
//!   the generation before (roadmap M16.13).
//!
//! These are faults of atomos's own code, as a cycle of `after` lists is:
//! decision 0154's kind "refused", raised by the registry, never entries of
//! the configuration's catalogue of findings, which a configuration
//! acknowledges.
//!
//! What a type carries needs no rule: a migration is declared of its
//! component ([`crate::migration::Component::migration`]), so no module
//! migrates state it does not own; an application that migrates on start
//! cannot be declared without saying how that is switched off
//! ([`crate::migration::application::Start`]); and no cycle of generations
//! can be declared, since every migration goes forward. Every order and
//! reach is the one dependency model's ([`atomos_graph`], decision 0159).

use std::collections::BTreeMap;
use std::fmt;
use std::panic::Location;

use atomos_database_terms::{Incomplete, Ordered, incomplete};
use atomos_graph::{Builder, Direction, Relation};

use crate::migration::application::{AutoMigrate, Start};
use crate::migration::declaration::{Check, Migration, MigrationId, Operation, Phase};
use crate::migration::isolation::Isolation;
use crate::migration::names::{Generation, Name};
use crate::migration::{Component, Migrations};

/// A rule over every declaration of a build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Rule {
    /// A component declared by two modules, or twice by one.
    ComponentDeclaredTwice,
    /// A role's isolation declared by two modules, or twice by one.
    RoleDeclaredTwice,
    /// Two migrations of one identifier.
    MigrationDeclaredTwice,
    /// Two migrations of one component over one edge in one phase, which
    /// nothing would order.
    EdgeClaimedTwice,
    /// A declaration that breaks a rule by itself.
    DeclarationRefused,
    /// A migration over an edge its component's step rules refuse.
    EdgeRefused,
    /// A generation the newest is not reached from.
    EdgeMissing,
    /// A contract that names an expand its component does not declare. A
    /// contract that completes no expand -- a field no longer written,
    /// taken away -- names none, and is held to nothing here.
    ContractWithoutItsExpand,
    /// A contract whose expand runs after it.
    ContractBeforeItsExpand,
    /// An application whose migration on start is switched off, and no
    /// migration of its module of the name it gives runs it as a job.
    ApplicationWithoutItsJob,
    /// A pinned component whose release is not of the newest generation
    /// its declarations name: a raise across a generation without the
    /// migration to it, a migration declared before the raise that ships
    /// its generation, or a release its carrier reads no generation from.
    ShippedGenerationNotNewest,
    /// A migration of a pinned component, an upstream's release, that
    /// names no claim among its checks.
    UpstreamWithoutItsClaim,
}

impl Rule {
    /// Its identifier, as a finding says it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::ComponentDeclaredTwice => "migration-component-declared-twice",
            Self::RoleDeclaredTwice => "migration-role-declared-twice",
            Self::MigrationDeclaredTwice => "migration-declared-twice",
            Self::EdgeClaimedTwice => "migration-edge-claimed-twice",
            Self::DeclarationRefused => "migration-declaration-refused",
            Self::EdgeRefused => "migration-edge-refused",
            Self::EdgeMissing => "migration-edge-missing",
            Self::ContractWithoutItsExpand => "migration-contract-without-its-expand",
            Self::ContractBeforeItsExpand => "migration-contract-before-its-expand",
            Self::ApplicationWithoutItsJob => "migration-application-without-its-job",
            Self::ShippedGenerationNotNewest => "migration-shipped-generation-not-newest",
            Self::UpstreamWithoutItsClaim => "migration-upstream-without-its-claim",
        }
    }
}

/// One finding: its rule, the line of the declaration it is about, and
/// what it says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The rule it breaks.
    pub rule: Rule,
    /// The declaration's line.
    pub at: &'static Location<'static>,
    /// What it says.
    pub text: String,
}

/// As a refusal is said: `error[<rule>] <file>:<line>: <text>`.
impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "error[{}] {}:{}: {}",
            self.rule.word(),
            self.at.file(),
            self.at.line(),
            self.text
        )
    }
}

/// The findings of every module's declarations, `declared` by module name,
/// in the order of their rules, then of the lines they are at -- the same
/// in whatever order the modules declared.
///
/// A component declared a second time is that one finding: its own
/// migrations are not checked besides, since one cause gives one finding.
#[must_use]
pub fn findings(declared: &BTreeMap<&'static str, Migrations>) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut owners: BTreeMap<Name, (&'static str, &Component)> = BTreeMap::new();
    let mut roles: BTreeMap<Name, (&'static str, &Isolation)> = BTreeMap::new();
    for (&module, migrations) in declared {
        for component in migrations.components() {
            if let Some((owner, first)) = owners.get(&component.name()) {
                findings.push(Finding {
                    rule: Rule::ComponentDeclaredTwice,
                    at: component.at(),
                    text: format!(
                        "{module} declares the component {}, which {owner} declares at {}:{}: a \
                         component's state has one owner",
                        component.name(),
                        first.at().file(),
                        first.at().line()
                    ),
                });
            } else {
                owners.insert(component.name(), (module, component));
                findings.extend(of_component(module, component));
            }
        }
        for isolation in migrations.isolations() {
            if let Some((owner, first)) = roles.get(&isolation.role()) {
                findings.push(Finding {
                    rule: Rule::RoleDeclaredTwice,
                    at: isolation.at(),
                    text: format!(
                        "{module} declares how the role {} is isolated, which {owner} declares at \
                         {}:{}: a role has one isolation",
                        isolation.role(),
                        first.at().file(),
                        first.at().line()
                    ),
                });
            } else {
                roles.insert(isolation.role(), (module, isolation));
            }
        }
        findings.extend(applications(module, migrations));
    }
    findings.sort_by(|one, other| {
        (one.rule, one.at.file(), one.at.line(), &one.text).cmp(&(
            other.rule,
            other.at.file(),
            other.at.line(),
            &other.text,
        ))
    });
    findings
}

/// The findings of one component's declarations.
fn of_component(module: &'static str, component: &Component) -> Vec<Finding> {
    let mut findings: Vec<Finding> = component
        .refused()
        .iter()
        .map(|&(refusal, at)| Finding {
            rule: Rule::DeclarationRefused,
            at,
            text: format!(
                "{module} declares a migration of {}: {refusal}",
                component.name()
            ),
        })
        .collect();
    let mut ids: BTreeMap<MigrationId, &Migration> = BTreeMap::new();
    let mut members: Vec<&Migration> = Vec::new();
    for migration in component.migrations() {
        let id = migration.id(module);
        if let Some(first) = ids.get(&id) {
            findings.push(Finding {
                rule: Rule::MigrationDeclaredTwice,
                at: migration.at(),
                text: format!(
                    "{id} is declared at {}:{} already: a migration has one identifier",
                    first.at().file(),
                    first.at().line()
                ),
            });
        } else {
            ids.insert(id, migration);
            members.push(migration);
        }
    }
    // In the order of their identifiers, so that nothing below depends on
    // the order they were declared in.
    members.sort_by_key(|migration| migration.id(module));
    findings.extend(edges(module, component, &members));
    findings.extend(paths(module, component, &members));
    findings.extend(contracts(module, component, &members));
    findings.extend(shipped(module, component, &members));
    findings
}

/// The findings of what a build ships of `component`, where its module
/// pins the release of its carrier: the pinned release, read by its
/// carrier as the installed package's version is, is of the newest generation its
/// declarations name -- the first it shipped, and every generation its
/// migrations, the refused ones among them, go from and to -- and each of
/// its migrations names a claim among its checks.
///
/// A raise of the pin within a generation (a patch release) is asked
/// nothing; a raise across one is refused until the migration to it is
/// declared, with its claim, in the same change.
fn shipped(module: &'static str, component: &Component, members: &[&Migration]) -> Vec<Finding> {
    let Some(pin) = component.pin() else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let name = component.name();
    // The first generation is among them, so there is a newest.
    let newest = generations(component, members)
        .last()
        .copied()
        .unwrap_or(pin.first);
    let text = match component.shipped_generation() {
        None => Some(match component.carrier() {
            Some(carrier) => format!(
                "{module} pins {name} at {}, from which {carrier} reads no generation: the \
                 generation a build ships cannot be read",
                pin.version
            ),
            None => format!(
                "{module} pins {name} at {} and names no carrier to read its generation from: \
                 the generation a build ships cannot be read",
                pin.version
            ),
        }),
        Some(ships) if ships > newest => Some(format!(
            "{module} ships {name} {}, of generation {ships}, which no migration of it reaches: \
             its declarations end at {newest}; a raise across a generation declares the \
             migration to it and its claim in the same change (CONTRIBUTING section 13a)",
            pin.version
        )),
        Some(ships) if ships < newest => Some(format!(
            "{module} ships {name} {}, of generation {ships}, and its declarations name \
             {newest}, a later one: the pin ships the newest generation declared, and a migration \
             is declared in the change that raises the pin to the generation it reaches",
            pin.version
        )),
        Some(_) => None,
    };
    findings.extend(text.map(|text| Finding {
        rule: Rule::ShippedGenerationNotNewest,
        at: component.at(),
        text,
    }));
    findings.extend(
        members
            .iter()
            .filter(|migration| {
                !migration
                    .declaration()
                    .verification
                    .iter()
                    .any(|check| matches!(check, Check::Claim(_)))
            })
            .map(|migration| Finding {
                rule: Rule::UpstreamWithoutItsClaim,
                at: migration.at(),
                text: format!(
                    "{} migrates {name}, a release of its upstream, and names no claim among its \
                     checks: the claim of the machine its stage-3 test runs on data of {} \
                     (CONTRIBUTING section 13a)",
                    migration.id(module),
                    migration.declaration().from
                ),
            }),
    );
    findings
}

/// The findings of `component`'s migrations that claim an edge and phase
/// one before them in the order of identifiers claims: two expands of one
/// edge, or two contracts, or two converts, would run in no declared order.
fn edges(module: &'static str, component: &Component, members: &[&Migration]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut claimed: BTreeMap<(Generation, Generation, &'static str), MigrationId> =
        BTreeMap::new();
    for migration in members {
        let declared = migration.declaration();
        let (from, to, phase) = (declared.from, declared.to, declared.phase.word());
        let id = migration.id(module);
        if let Some(first) = claimed.get(&(from, to, phase)) {
            findings.push(Finding {
                rule: Rule::EdgeClaimedTwice,
                at: migration.at(),
                text: format!(
                    "{id} is a second {phase} of {} over {from}->{to}, beside {first}: one \
                     migration for each edge and phase",
                    component.name()
                ),
            });
        } else {
            claimed.insert((from, to, phase), id);
        }
    }
    findings
}

/// The findings of `migrations`' applications whose migration on start is
/// switched off: the module runs it instead as a `job.run` of the
/// migrations of the name the application gives (rule 6), or nothing
/// would.
fn applications(module: &'static str, migrations: &Migrations) -> Vec<Finding> {
    migrations
        .applications()
        .iter()
        .filter_map(|application| {
            let Start::Migrates(AutoMigrate::DisabledBy { migration, .. }) = application.start()
            else {
                return None;
            };
            let runs = migrations
                .components()
                .iter()
                .flat_map(Component::migrations)
                .any(|declared| {
                    declared.declaration().name == migration
                        && declared
                            .declaration()
                            .steps
                            .iter()
                            .any(|step| matches!(step.operation, Operation::JobRun(_)))
                });
            (!runs).then(|| Finding {
                rule: Rule::ApplicationWithoutItsJob,
                at: application.at(),
                text: format!(
                    "{module} switches off {}'s migration on start and declares no migration \
                     {migration} that runs it as a job.run: nothing would migrate it",
                    application.name()
                ),
            })
        })
        .collect()
}

/// The findings of the edges of `component`'s migrations: each one its
/// step rules refuse, and each edge missing on the way to its newest
/// generation.
fn paths(module: &'static str, component: &Component, members: &[&Migration]) -> Vec<Finding> {
    let mut findings = Vec::new();
    let generations = generations(component, members);
    let compatibility = component.compatibility();
    let mut builder: Builder<Generation> = Builder::new();
    for &generation in &generations {
        builder.node(generation);
    }
    for migration in members {
        let declared = migration.declaration();
        // The newer form is made from the older one. An edge the rules
        // refuse is said as that, and still bridges its generations: one
        // finding for one cause, never a gap besides.
        builder.edge(declared.to, Relation::BuiltFrom, declared.from, "migrated");
        if let Some(refused) = compatibility.refused(declared.from, declared.to, &generations) {
            findings.push(Finding {
                rule: Rule::EdgeRefused,
                at: migration.at(),
                text: format!(
                    "{} is an edge the step rules of {} refuse ({refused}): no plan takes it",
                    migration.id(module),
                    component.name(),
                ),
            });
        }
    }
    // A refused declaration is said as that, and bridges its generations
    // as an admitted one does.
    for &(from, to) in component.bridged() {
        builder.edge(to, Relation::BuiltFrom, from, "refused");
    }
    // Every edge is between two generations given as nodes, so the graph
    // builds. From each generation, the furthest one its edges reach: where
    // a later one is named, the edge to the next is missing -- once, for
    // every generation that stops there.
    let missing: Vec<(Generation, Generation)> =
        builder.build().ok().map_or_else(Vec::new, |graph| {
            let mut missing = Vec::new();
            for node in graph.nodes() {
                let reached = graph.closure(&[node], Direction::Dependents, |relation| {
                    relation == Relation::BuiltFrom
                });
                let furthest = reached.iter().map(|&node| graph[node]).max();
                let next = generations
                    .iter()
                    .find(|&&one| furthest.is_some_and(|furthest| one > furthest));
                if let (Some(furthest), Some(&next)) = (furthest, next)
                    && !missing.contains(&(furthest, next))
                {
                    missing.push((furthest, next));
                }
            }
            missing
        });
    findings.extend(missing.into_iter().map(|(from, to)| Finding {
        rule: Rule::EdgeMissing,
        at: component.at(),
        text: format!(
            "no migration of {} goes on from {from}: the edge {from}->{to} is missing on the way \
             to {}",
            component.name(),
            generations.last().copied().unwrap_or(to)
        ),
    }));
    findings
}

/// The generations `component`'s declarations name, oldest first, each
/// once: those its migrations go from and to, the refused ones among them,
/// and the first it shipped where it is pinned, from which its migrations
/// begin.
fn generations(component: &Component, members: &[&Migration]) -> Vec<Generation> {
    let first = component.pin().map(|pin| pin.first);
    let mut generations: Vec<Generation> = members
        .iter()
        .flat_map(|migration| [migration.declaration().from, migration.declaration().to])
        .chain(
            component
                .bridged()
                .iter()
                .flat_map(|&(from, to)| [from, to]),
        )
        .chain(first)
        .collect();
    generations.sort_unstable();
    generations.dedup();
    generations
}

/// The findings of `component`'s contracts: one that names no expand of
/// it, and one whose expands of that name all run after it.
///
/// A component's migrations run in an order: each after every migration
/// whose generation it starts from or later, and at one edge the expand
/// before the contract and the convert. A contract completes an expand
/// that this order puts before it; of several expands of the name, any
/// one before it will do.
fn contracts(module: &'static str, component: &Component, members: &[&Migration]) -> Vec<Finding> {
    let mut builder: Builder<MigrationId> = Builder::new();
    for later in members {
        builder.node(later.id(module));
        let declared = later.declaration();
        for earlier in members {
            let before = earlier.declaration();
            let generation_before = before.to <= declared.from;
            let expand_first = before.from == declared.from
                && before.to == declared.to
                && before.phase == Phase::Expand
                && declared.phase != Phase::Expand;
            if generation_before || expand_first {
                builder.edge(
                    later.id(module),
                    Relation::OrderedAfter,
                    earlier.id(module),
                    "a later generation, or its edge's expand",
                );
            }
        }
    }
    // Every edge is between two migrations given as nodes, so the graph
    // builds.
    builder.build().ok().map_or_else(Vec::new, |graph| {
        let before = |contract: &Migration| -> Vec<MigrationId> {
            graph
                .node(&contract.id(module))
                .map_or_else(Vec::new, |node| {
                    graph
                        .closure(&[node], Direction::Dependencies, Relation::orders)
                        .into_iter()
                        .map(|node| graph[node])
                        .collect()
                })
        };
        incomplete(members, |contract, expand| {
            before(contract).contains(&expand.id(module))
        })
        .into_iter()
        .map(|found| match found {
            Incomplete::AfterIt { contract, first } => Finding {
                rule: Rule::ContractBeforeItsExpand,
                at: contract.at(),
                text: format!(
                    "{} completes {}, which runs after it: a contract runs after the expand it \
                     completes, at its edge or a later one",
                    contract.id(module),
                    first.id(module)
                ),
            },
            Incomplete::Without { contract, expand } => Finding {
                rule: Rule::ContractWithoutItsExpand,
                at: contract.at(),
                text: format!(
                    "{} completes the expand {expand}, which {} has none of",
                    contract.id(module),
                    component.name()
                ),
            },
        })
        .collect()
    })
}

/// A migration as the one order of contracts and their expands reads it
/// (`atomos_database_terms::incomplete`): its declared name and phase.
impl Ordered for Migration {
    type Name = Name;

    fn name(&self) -> &Name {
        &self.declaration().name
    }

    fn phase(&self) -> &Phase {
        &self.declaration().phase
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::panic::Location;

    use super::{Finding, Rule, findings};
    use crate::limit::Limit;
    use crate::migration::application::{Application, AutoMigrate, Start, Switch};
    use crate::migration::declaration::{
        Basis, Check, CostModel, Declaration, FailurePolicy, Image, Impact, Job, Marker,
        MigrationStep, Operation, Phase, Reversibility, Scope, Shape, Trigger,
    };
    use crate::migration::isolation::{Isolate, Isolation};
    use crate::migration::names::{Generation, Identifier, Name};
    use crate::migration::rules::{Compatibility, Denied, Floor, Mixed, Skipping};
    use crate::migration::vector::{Carrier, Granularity};
    use crate::migration::{Component, Migrations, Pin};

    const STORE: Name = Name::new("store");
    const ONE_STEP: Compatibility = Compatibility {
        skipping: Skipping::OneStep,
        floors: &[],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "a test's",
    };

    /// A rolled, compatible migration from `from` to `to`, in `phase`.
    fn migration(from: u32, to: u32, name: &'static str, phase: Phase) -> Declaration {
        Declaration {
            from: Generation::of(&[from]),
            to: Generation::of(&[to]),
            name: Name::new(name),
            trigger: Trigger::Version,
            scope: Scope::Unit,
            shape: Shape::Rolling,
            phase,
            reversibility: Reversibility::Compatible,
            preconditions: Vec::new(),
            steps: vec![MigrationStep {
                operation: Operation::ImageHop,
                limit: Limit::minutes(20),
            }],
            verification: Vec::new(),
            impact: Impact::Pause(CostModel::new(30, 300, Basis::Modelled)),
            on_failure: FailurePolicy::Revert,
        }
    }

    fn expand(from: u32, to: u32, name: &'static str) -> Declaration {
        migration(from, to, name, Phase::Expand)
    }

    fn contract(from: u32, to: u32, name: &'static str, completes: &'static str) -> Declaration {
        migration(
            from,
            to,
            name,
            Phase::Contract {
                completes: Some(Name::new(completes)),
            },
        )
    }

    /// The module `example`, declaring `component`.
    fn example(component: Component) -> BTreeMap<&'static str, Migrations> {
        BTreeMap::from([("example", Migrations::new().component(component))])
    }

    /// The component `store` moving by `compatibility`, with `declarations`.
    fn store(compatibility: Compatibility, declarations: Vec<Declaration>) -> Component {
        declarations
            .into_iter()
            .fold(Component::new(STORE, compatibility), Component::migration)
    }

    /// Each finding's rule and text.
    fn said(declared: &BTreeMap<&'static str, Migrations>) -> Vec<(Rule, String)> {
        findings(declared)
            .into_iter()
            .map(|finding| (finding.rule, finding.text))
            .collect()
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_chain_of_edges_with_contracts_after_their_expands_raises_nothing() {
        // Positive: expand and contract at one edge, a contract an edge
        // after its expand (the parallel change), a one-step chain without
        // a gap; and a component without migrations, as upstream's are.
        let declarations = vec![
            expand(1, 2, "add-column"),
            contract(1, 2, "drop-old-index", "add-column"),
            expand(2, 3, "add-table"),
            contract(3, 4, "drop-column", "add-table"),
            migration(3, 4, "recode", Phase::Convert),
        ];
        assert_eq!(said(&example(store(ONE_STEP, declarations))), []);
        assert_eq!(said(&example(store(ONE_STEP, Vec::new()))), []);
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_gap_is_one_finding_naming_its_missing_edge_at_the_component_s_line() {
        // Boundary: two generations stop at the same gap (1 and 2 both
        // reach 2): one cause, one finding; a second gap, a second finding.
        let component = Component::new(STORE, Compatibility::OWN);
        let line = line!() - 1;
        let component = component
            .migration(expand(1, 2, "a"))
            .migration(expand(3, 4, "b"))
            .migration(expand(5, 6, "c"));
        let found: Vec<(Rule, u32, String)> = findings(&example(component))
            .into_iter()
            .map(|finding| (finding.rule, finding.at.line(), finding.text))
            .collect();
        assert_eq!(
            found,
            [
                (
                    Rule::EdgeMissing,
                    line,
                    "no migration of store goes on from 2: the edge 2->3 is missing on the way to 6"
                        .to_owned()
                ),
                (
                    Rule::EdgeMissing,
                    line,
                    "no migration of store goes on from 4: the edge 4->5 is missing on the way to 6"
                        .to_owned()
                ),
            ]
        );
    }

    /// Verifies: REQ-MIGRATIONS-9, REQ-MIGRATIONS-4. Technique: partition. Oracle: specification.
    #[test]
    fn an_edge_the_step_rules_refuse_is_said_with_why_and_takes_no_part_in_a_gap() {
        // Partition over the three refusals of a step rule: a one-step
        // component's skip, a step from below a floor, a step to a denied
        // generation; oracle: update-compatibility section 3.2.
        const FLOORED: Compatibility = Compatibility {
            skipping: Skipping::Free,
            floors: &[Floor {
                to: Generation::of(&[3]),
                at_least: Generation::of(&[2]),
            }],
            denied: &[],
            mixed: Mixed::None,
            source: "a test's",
        };
        const DENYING: Compatibility = Compatibility {
            skipping: Skipping::Free,
            floors: &[],
            denied: &[Denied {
                generation: Generation::of(&[2]),
                advisory: "not recommended upstream",
            }],
            mixed: Mixed::None,
            source: "a test's",
        };
        // Each breaker declared on a line of its own, which its finding
        // names.
        let skipping = store(ONE_STEP, vec![expand(1, 2, "a"), expand(2, 3, "b")]);
        let skip_line = line!() + 1;
        let skipping = skipping.migration(expand(1, 3, "skip"));
        let floored = Component::new(STORE, FLOORED);
        let below_line = line!() + 1;
        let floored = floored.migration(expand(1, 3, "below"));
        let floored = floored
            .migration(expand(1, 2, "a"))
            .migration(expand(2, 3, "b"));
        let denying = Component::new(STORE, DENYING);
        let denied_line = line!() + 1;
        let denying = denying.migration(expand(1, 2, "to-denied"));
        let cases = [
            (
                skipping,
                skip_line,
                "example/store/1->3/skip is an edge the step rules of store refuse (it jumps over 2, one step at a time): no plan takes it",
            ),
            (
                floored,
                below_line,
                "example/store/1->3/below is an edge the step rules of store refuse (3 and later are taken from 2 on): no plan takes it",
            ),
            (
                denying,
                denied_line,
                "example/store/1->2/to-denied is an edge the step rules of store refuse (2 is denied: not recommended upstream): no plan takes it",
            ),
        ];
        for (component, line, says) in cases {
            // One cause, one finding: the refused edge is no gap besides.
            let found: Vec<(Rule, u32, String)> = findings(&example(component))
                .into_iter()
                .map(|finding| (finding.rule, finding.at.line(), finding.text))
                .collect();
            assert_eq!(found, [(Rule::EdgeRefused, line, says.to_owned())]);
        }
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_contract_completes_an_expand_of_its_component_that_runs_before_it() {
        // Partition: the expand missing, the name a convert's, the expand at
        // a later edge, one of two expands of the name before it; oracle:
        // the database standard's order (docs/database/access.md).
        let without = store(ONE_STEP, vec![expand(1, 2, "a")]);
        let without_line = line!() + 1;
        let without = without.migration(contract(1, 2, "drop", "nothing"));
        let found: Vec<(Rule, u32, String)> = findings(&example(without))
            .into_iter()
            .map(|finding| (finding.rule, finding.at.line(), finding.text))
            .collect();
        assert_eq!(
            found,
            [(
                Rule::ContractWithoutItsExpand,
                without_line,
                "example/store/1->2/drop completes the expand nothing, which store has none of"
                    .to_owned()
            )]
        );
        let converting = store(
            ONE_STEP,
            vec![
                migration(1, 2, "recode", Phase::Convert),
                contract(1, 2, "drop", "recode"),
            ],
        );
        assert_eq!(
            said(&example(converting))[0].0,
            Rule::ContractWithoutItsExpand
        );
        let component = Component::new(STORE, ONE_STEP);
        let line = line!() + 1;
        let component = component.migration(contract(1, 2, "drop", "add"));
        let early = component.migration(expand(2, 3, "add"));
        let found = findings(&example(early));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].rule, found[0].at.line()),
            (Rule::ContractBeforeItsExpand, line)
        );
        assert_eq!(
            found[0].text,
            "example/store/1->2/drop completes example/store/2->3/add, which runs after it: a \
             contract runs after the expand it completes, at its edge or a later one"
        );
        // Two expands of one name, one before the contract: it completes
        // that one.
        let twice = store(
            ONE_STEP,
            vec![
                expand(1, 2, "add"),
                contract(2, 3, "drop", "add"),
                expand(3, 4, "add"),
            ],
        );
        assert_eq!(said(&example(twice)), []);
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: state transition: a subject
    /// contracted, expanded again a release later, and contracted once
    /// more. Oracle: the database standard's parallel change, held by the
    /// one rule `atomos-db`'s Diesel migrations are held to
    /// (`atomos_database_terms::incomplete`): a subject may be used again
    /// after years, as `my-shop`'s `email` is.
    #[test]
    fn my_shop_s_subject_used_again_after_its_contract_raises_nothing() {
        let email = store(
            ONE_STEP,
            vec![
                migration(1, 2, "drop-email", Phase::Contract { completes: None }),
                expand(2, 3, "add-email"),
                contract(3, 4, "drop-old-email", "add-email"),
            ],
        );
        let declared = BTreeMap::from([("my-shop", Migrations::new().component(email))]);
        assert_eq!(said(&declared), []);
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_component_has_one_owner() {
        // Partition: declared by two modules, and twice by one.
        let first = Component::new(STORE, ONE_STEP);
        let first_line = line!() - 1;
        let second = Component::new(STORE, ONE_STEP);
        let second_line = line!() - 1;
        let twice = BTreeMap::from([
            ("alpha", Migrations::new().component(first.clone())),
            ("beta", Migrations::new().component(second.clone())),
        ]);
        let found = findings(&twice);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].rule, found[0].at.line()),
            (Rule::ComponentDeclaredTwice, second_line)
        );
        assert_eq!(
            found[0].text,
            format!(
                "beta declares the component store, which alpha declares at {}:{first_line}: a \
                 component's state has one owner",
                file!()
            )
        );
        let one = BTreeMap::from([(
            "alpha",
            Migrations::new().component(first).component(second),
        )]);
        assert_eq!(findings(&one)[0].rule, Rule::ComponentDeclaredTwice);
        // One cause, one finding: the second declaration's own gap is not
        // said besides; the first's is.
        let gapped = || {
            Component::new(STORE, ONE_STEP)
                .migration(expand(1, 2, "a"))
                .migration(expand(3, 4, "b"))
        };
        let both = BTreeMap::from([
            ("alpha", Migrations::new().component(gapped())),
            ("beta", Migrations::new().component(gapped())),
        ]);
        let rules: Vec<Rule> = findings(&both)
            .into_iter()
            .map(|finding| finding.rule)
            .collect();
        assert_eq!(rules, [Rule::ComponentDeclaredTwice, Rule::EdgeMissing]);
    }

    /// Verifies: REQ-MIGRATIONS-19, REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_role_has_one_isolation() {
        // Partition: one module's role, and the same role again in
        // another module, at its line.
        let row = || {
            Isolation::new(
                Name::new("kubernetes-node"),
                Isolate::Drain,
                Check::Invariant(Name::new("no-evictable-pod-left")),
                None,
            )
        };
        let alpha = BTreeMap::from([("alpha", Migrations::new().isolation(row()))]);
        assert_eq!(findings(&alpha), []);
        let first = row();
        let second = Isolation::new(
            Name::new("kubernetes-node"),
            Isolate::Drain,
            Check::Invariant(Name::new("no-evictable-pod-left")),
            None,
        );
        let second_line = line!() - 6;
        let twice = BTreeMap::from([
            ("alpha", Migrations::new().isolation(first.clone())),
            ("beta", Migrations::new().isolation(second)),
        ]);
        let found = findings(&twice);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].rule, found[0].at.line()),
            (Rule::RoleDeclaredTwice, second_line)
        );
        assert_eq!(
            found[0].text,
            format!(
                "beta declares how the role kubernetes-node is isolated, which alpha declares at \
                 {}:{}: a role has one isolation",
                first.at().file(),
                first.at().line()
            )
        );
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn one_migration_claims_an_edge_in_a_phase() {
        // Partition: an expand and a contract of one edge (two phases,
        // admitted); two expands of one edge (refused, at the one after in
        // the order of identifiers, whichever was declared first); two
        // converts of one edge.
        let phases = store(
            ONE_STEP,
            vec![expand(1, 2, "add"), contract(1, 2, "drop", "add")],
        );
        assert_eq!(said(&example(phases)), []);
        let component = Component::new(STORE, ONE_STEP);
        let later_line = line!() + 1;
        let component = component.migration(expand(1, 2, "widen"));
        let component = component.migration(expand(1, 2, "add"));
        let found: Vec<(Rule, u32, String)> = findings(&example(component))
            .into_iter()
            .map(|finding| (finding.rule, finding.at.line(), finding.text))
            .collect();
        assert_eq!(
            found,
            [(
                Rule::EdgeClaimedTwice,
                later_line,
                "example/store/1->2/widen is a second expand of store over 1->2, beside \
                 example/store/1->2/add: one migration for each edge and phase"
                    .to_owned()
            )]
        );
        let converts = store(
            ONE_STEP,
            vec![
                migration(1, 2, "recode", Phase::Convert),
                migration(1, 2, "rewrite", Phase::Convert),
            ],
        );
        assert_eq!(
            said(&example(converts)),
            [(
                Rule::EdgeClaimedTwice,
                "example/store/1->2/rewrite is a second convert of store over 1->2, beside \
                 example/store/1->2/recode: one migration for each edge and phase"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-MIGRATIONS-14, REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn an_application_whose_migration_on_start_is_off_is_migrated_by_its_module_s_job() {
        // Partition over rule 6: the job declared under the name given; no
        // migration of that name; one of that name without a job; and the
        // starts that need none (plain, unavoidable).
        let off = Start::Migrates(AutoMigrate::DisabledBy {
            switch: Switch::Flag("--skip-migrations"),
            migration: Name::new("app-migrate"),
        });
        let job = Job {
            image: Image::new(
                "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            command: &["app", "migrate"],
            role: Name::new("app-migrator"),
            marker: Marker::SchemaRow {
                table: Identifier::new("app_migrations"),
            },
        };
        let running = |name: &'static str| Declaration {
            reversibility: Reversibility::Snapshotted,
            on_failure: FailurePolicy::Restore,
            steps: vec![
                MigrationStep {
                    operation: Operation::CnpgBackup,
                    limit: Limit::minutes(30),
                },
                MigrationStep {
                    operation: Operation::JobRun(job),
                    limit: Limit::minutes(10),
                },
            ],
            ..expand(1, 2, name)
        };
        let module = |declaration: Declaration, start: Start| {
            BTreeMap::from([(
                "example",
                Migrations::new()
                    .component(store(ONE_STEP, vec![declaration]))
                    .application(Application::new(Name::new("wiki"), start)),
            )])
        };
        assert_eq!(said(&module(running("app-migrate"), off)), []);
        for start in [Start::Plain, Start::Migrates(AutoMigrate::Unavoidable)] {
            assert_eq!(said(&module(expand(1, 2, "other"), start)), []);
        }
        let application = Application::new(Name::new("wiki"), off);
        let line = line!() - 1;
        let says = "example switches off wiki's migration on start and declares no migration \
                    app-migrate that runs it as a job.run: nothing would migrate it";
        for declaration in [running("other"), expand(1, 2, "app-migrate")] {
            let declared = BTreeMap::from([(
                "example",
                Migrations::new()
                    .component(store(ONE_STEP, vec![declaration]))
                    .application(application.clone()),
            )]);
            let found: Vec<(Rule, u32, String)> = findings(&declared)
                .into_iter()
                .map(|finding| (finding.rule, finding.at.line(), finding.text))
                .collect();
            assert_eq!(
                found,
                [(Rule::ApplicationWithoutItsJob, line, says.to_owned())]
            );
        }
    }

    /// Verifies: REQ-MIGRATIONS-9, REQ-MIGRATIONS-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_migration_has_one_identifier_and_a_refused_declaration_is_said_at_its_line() {
        let component = Component::new(STORE, ONE_STEP).migration(expand(1, 2, "a"));
        let again = line!() + 1;
        let component = component.migration(expand(1, 2, "a"));
        let refused = line!() + 1;
        let component = component.migration(expand(3, 2, "back"));
        let found = findings(&example(component));
        let rules: Vec<(Rule, u32)> = found
            .iter()
            .map(|finding| (finding.rule, finding.at.line()))
            .collect();
        assert_eq!(
            rules,
            [
                (Rule::MigrationDeclaredTwice, again),
                (Rule::DeclarationRefused, refused)
            ]
        );
        assert!(
            found[0]
                .text
                .starts_with("example/store/1->2/a is declared at"),
            "{}",
            found[0]
        );
        assert_eq!(
            found[1].text,
            "example declares a migration of store: store goes from 3 to 2: a generation only goes up"
        );
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_finding_is_said_as_a_refusal_with_its_rule_and_line() {
        let finding = Finding {
            rule: Rule::EdgeMissing,
            at: Location::caller(),
            text: "the edge 2->3 is missing".to_owned(),
        };
        assert_eq!(
            finding.to_string(),
            format!(
                "error[migration-edge-missing] {}:{}: the edge 2->3 is missing",
                finding.at.file(),
                finding.at.line()
            )
        );
        let words = [
            Rule::ComponentDeclaredTwice,
            Rule::RoleDeclaredTwice,
            Rule::MigrationDeclaredTwice,
            Rule::EdgeClaimedTwice,
            Rule::DeclarationRefused,
            Rule::EdgeRefused,
            Rule::EdgeMissing,
            Rule::ContractWithoutItsExpand,
            Rule::ContractBeforeItsExpand,
            Rule::ApplicationWithoutItsJob,
            Rule::ShippedGenerationNotNewest,
            Rule::UpstreamWithoutItsClaim,
        ]
        .map(Rule::word);
        assert_eq!(
            words,
            [
                "migration-component-declared-twice",
                "migration-role-declared-twice",
                "migration-declared-twice",
                "migration-edge-claimed-twice",
                "migration-declaration-refused",
                "migration-edge-refused",
                "migration-edge-missing",
                "migration-contract-without-its-expand",
                "migration-contract-before-its-expand",
                "migration-application-without-its-job",
                "migration-shipped-generation-not-newest",
                "migration-upstream-without-its-claim",
            ]
        );
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: metamorphic. Oracle: invariant.
    #[test]
    fn the_findings_do_not_depend_on_the_order_migrations_are_declared_in() {
        // Metamorphic: the same declarations in reverse give the same
        // findings, word for word -- among them two expands of one name,
        // two contracts that each complete one after them, and two expands
        // of one edge.
        let declarations = || {
            vec![
                expand(1, 2, "add"),
                contract(2, 3, "drop", "add"),
                expand(3, 4, "add"),
                contract(1, 2, "first", "later"),
                contract(3, 4, "second", "later"),
                expand(4, 5, "later"),
                expand(4, 5, "also"),
                expand(6, 7, "beyond"),
            ]
        };
        let text = |declarations: Vec<Declaration>| -> Vec<(Rule, String)> {
            said(&example(store(ONE_STEP, declarations)))
        };
        let mut reversed = declarations();
        reversed.reverse();
        let forward = text(declarations());
        assert_eq!(forward, text(reversed));
        let rules: Vec<Rule> = forward.iter().map(|(rule, _)| *rule).collect();
        assert_eq!(
            rules,
            [
                Rule::EdgeClaimedTwice,
                Rule::EdgeMissing,
                Rule::ContractBeforeItsExpand,
                Rule::ContractBeforeItsExpand
            ]
        );
    }

    /// An upstream filesystem's rules: skipped one series at a time so
    /// that a gap shows.
    const SERIES: Compatibility = Compatibility {
        skipping: Skipping::OneStep,
        floors: &[],
        denied: &[],
        mixed: Mixed::n_minus(1),
        source: "a test's",
    };

    /// Where a build carries the filesystem: its package, whose generation
    /// is its series.
    const FILESYSTEM: Carrier = Carrier::Package {
        name: "filesystem-utils",
        granularity: Granularity::Minor,
    };

    /// The claim of the machine a path's stage-3 test runs.
    const ON_FORMER_DATA: Name = Name::new("filesystem-keeps-the-former-series-data");

    /// The component `filesystem`, carried by [`FILESYSTEM`] at the
    /// release `version` pinned, first shipped at 2.4, declared at the
    /// caller's line.
    #[track_caller]
    fn pinned(version: &'static str) -> Component {
        Component::new(Name::new("filesystem"), SERIES)
            .carried_by(FILESYSTEM)
            .pinned(Pin {
                version,
                first: Generation::of(&[2, 4]),
            })
    }

    /// A migration of the series `from` to `to` of 2, naming the claim its
    /// stage-3 test runs where `claimed`.
    fn series(from: u32, to: u32, name: &'static str, claimed: bool) -> Declaration {
        Declaration {
            from: Generation::of(&[2, from]),
            to: Generation::of(&[2, to]),
            verification: if claimed {
                vec![
                    Check::Invariant(Name::new("pool-imported")),
                    Check::Claim(ON_FORMER_DATA),
                ]
            } else {
                vec![Check::Invariant(Name::new("pool-imported"))]
            },
            ..expand(1, 2, name)
        }
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: partition. Oracle: specification.
    #[test]
    fn an_upstream_component_ships_the_newest_generation_its_migrations_reach() {
        // Positive, by partition of the raises: the first release shipped,
        // with no migration; a patch release of its series, which keeps the
        // stored form and needs none; a raise to the next series with the
        // migration to it, which names its claim; and the same in Debian's
        // spelling, with an epoch, a suffix and a revision.
        assert_eq!(said(&example(pinned("2.4.0"))), []);
        assert_eq!(said(&example(pinned("2.4.9"))), []);
        assert_eq!(
            said(&example(pinned("2.5.0").migration(series(
                4,
                5,
                "raise-features",
                true
            )))),
            []
        );
        assert_eq!(
            said(&example(
                pinned("1:2.6.1+atomos1-1")
                    .migration(series(4, 5, "raise-features", true))
                    .migration(series(5, 6, "raise-features", true))
            )),
            []
        );
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_raise_across_a_generation_without_its_migration_is_refused_at_the_component() {
        // Breaker: the pin raised to the next series and nothing declared
        // -- what a block that raises the version alone writes.
        let component = pinned("2.5.0");
        let line = line!() - 1;
        let found: Vec<(Rule, u32, String)> = findings(&example(component))
            .into_iter()
            .map(|finding| (finding.rule, finding.at.line(), finding.text))
            .collect();
        assert_eq!(
            found,
            [(
                Rule::ShippedGenerationNotNewest,
                line,
                "example ships filesystem 2.5.0, of generation 2.5, which no migration of it \
                 reaches: its declarations end at 2.4; a raise across a generation declares the \
                 migration to it and its claim in the same change (CONTRIBUTING section 13a)"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: partition. Oracle: specification.
    #[test]
    fn a_migration_ahead_of_its_raise_or_a_pin_without_a_generation_is_refused() {
        // Breakers: a migration to 2.6 declared while 2.5 ships; a pin
        // whose release begins with no series; and a pin with no carrier
        // to read it.
        let ahead = pinned("2.5.3")
            .migration(series(4, 5, "raise-features", true))
            .migration(series(5, 6, "raise-features", true));
        assert_eq!(
            said(&example(ahead)),
            [(
                Rule::ShippedGenerationNotNewest,
                "example ships filesystem 2.5.3, of generation 2.5, and its declarations name \
                 2.6, a later one: the pin ships the newest generation declared, and a migration \
                 is declared in the change that raises the pin to the generation it reaches"
                    .to_owned()
            )]
        );
        assert_eq!(
            said(&example(pinned("trunk"))),
            [(
                Rule::ShippedGenerationNotNewest,
                "example pins filesystem at trunk, from which the minor of the package \
                 filesystem-utils reads no generation: the generation a build ships cannot be read"
                    .to_owned()
            )]
        );
        let uncarried = Component::new(Name::new("filesystem"), SERIES).pinned(Pin {
            version: "2.4.0",
            first: Generation::of(&[2, 4]),
        });
        assert_eq!(
            said(&example(uncarried)),
            [(
                Rule::ShippedGenerationNotNewest,
                "example pins filesystem at 2.4.0 and names no carrier to read its generation \
                 from: the generation a build ships cannot be read"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-MIGRATIONS-54. Technique: partition. Oracle: specification.
    #[test]
    fn an_upstream_migration_names_the_claim_of_its_stage_3_test() {
        // Breaker: the migration to 2.5 declared with an invariant alone;
        // the finding is at its line, and the shipped generation holds.
        let component = pinned("2.5.0");
        let line = line!() + 1;
        let component = component.migration(series(4, 5, "raise-features", false));
        let found: Vec<(Rule, u32, String)> = findings(&example(component))
            .into_iter()
            .map(|finding| (finding.rule, finding.at.line(), finding.text))
            .collect();
        assert_eq!(
            found,
            [(
                Rule::UpstreamWithoutItsClaim,
                line,
                "example/filesystem/2.4->2.5/raise-features migrates filesystem, a release of its \
                 upstream, and names no claim among its checks: the claim of the machine its \
                 stage-3 test runs on data of 2.4 (CONTRIBUTING section 13a)"
                    .to_owned()
            )]
        );
        // atomos's own components are held to no claim here: their forms
        // are atomos's (decision 0082 before 1.0, section 13a after).
        let own = store(ONE_STEP, vec![expand(1, 2, "add")]);
        assert_eq!(said(&example(own)), []);
    }

    /// Verifies: REQ-MIGRATIONS-54, REQ-MIGRATIONS-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_pinned_component_s_migrations_begin_at_the_first_generation_it_shipped() {
        // Boundary: a migration from 2.5 to 2.6 declared, the first shipped
        // 2.4 -- the edge 2.4->2.5 is missing, though the pin's generation
        // is the newest named.
        let component = pinned("2.6.0").migration(series(5, 6, "raise-features", true));
        assert_eq!(
            said(&example(component)),
            [(
                Rule::EdgeMissing,
                "no migration of filesystem goes on from 2.4: the edge 2.4->2.5 is missing on the \
                 way to 2.6"
                    .to_owned()
            )]
        );
    }

    /// Verifies: REQ-MIGRATIONS-54, REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_raise_of_an_upstream_component_is_one_finding() {
        // One cause, one finding: the migration to 2.5 is refused (no
        // step), and its edge still bridges 2.4 to 2.5 -- no gap from the
        // first generation, and the pin's generation is the newest named.
        let refused = Declaration {
            steps: Vec::new(),
            ..series(4, 5, "raise-features", true)
        };
        let component = pinned("2.5.0").migration(refused);
        let rules: Vec<Rule> = findings(&example(component))
            .into_iter()
            .map(|finding| finding.rule)
            .collect();
        assert_eq!(rules, [Rule::DeclarationRefused]);
    }

    /// Verifies: REQ-MIGRATIONS-9. Technique: partition. Oracle: specification.
    #[test]
    fn a_refused_declaration_bridges_its_edge_and_a_gap_beside_it_is_its_own_finding() {
        // Partition of the causes: the refused 3->4 (no step) is one; the
        // gap 2->3, which mending the refusal would leave, is another. The
        // refused edge bridges 3 to 4, so no gap from 3 is said besides.
        let refused = Declaration {
            steps: Vec::new(),
            ..expand(3, 4, "b")
        };
        let component = store(ONE_STEP, vec![expand(1, 2, "a"), refused]);
        let rules: Vec<Rule> = said(&example(component))
            .into_iter()
            .map(|(rule, _)| rule)
            .collect();
        assert_eq!(rules, [Rule::DeclarationRefused, Rule::EdgeMissing]);
    }
}
