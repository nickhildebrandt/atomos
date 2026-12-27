// SPDX-License-Identifier: Apache-2.0

//! A module's declarations in one text: the same bytes for the same
//! declarations, and different bytes for different ones, so that the
//! plan's digest (§2.5, M9.16) names exactly what it was planned from.
//!
//! A line for each fact, its word first, its fields after it, each
//! separated by a tab:
//!
//! ```text
//! component\t<name>\t<skipping>\t<mixed>     each component
//! floor\t<to>\t<at least>                    its floors, as declared
//! denied\t<generation>\t<advisory>           its denied generations
//! source\t<text>                             where its rules come from
//! carried-by\tpackage\t<name>\t<granularity>  where a build carries it
//! pinned\t<release>\t<first>                 the release of it a module's
//!                                          code pins, and its first
//!                                          generation
//! migration\t<id>                            each of its migrations
//! trigger\t...  scope\t...  shape\t...  phase\t...  reversibility\t...
//! precondition\t<predicate>                  as declared
//! step\t<seconds>\t<operation>\t...          as declared; a long limit's
//! because\t<text>                            reason after its step, and a
//! argument\t<text>                           job's arguments after it
//! check\tclaim|invariant\t<name>             as declared
//! impact\t...  on-failure\t<policy>
//! application\t<name>\t<start>...            each application
//! isolation\t<role>\t<isolate>\t<check>\t...  each role's isolation
//! ```
//!
//! What is a list in a declaration -- floors, preconditions, steps, checks
//! -- keeps its order, which means something. What is a set -- a module's
//! components, a component's migrations, the applications, the isolations --
//! is written in
//! the order of its blocks' text, so that the order they were declared in
//! changes nothing. A declaration the registry refuses is no part of it.
//!
//! Words are the variants' own ([`atomos_database_terms::Phase::word`]
//! and their kin), names and generations their one spelling, and a text
//! written by hand -- an
//! advisory, a reason, an argument -- escapes a backslash, a tab and a line
//! feed as `\\`, `\t` and `\n` and nothing else, as atomos-graph's
//! canonical form does, so that no field runs into the next. The line a
//! declaration was written at is no part of it: moving a declaration in its
//! file changes no plan.

use crate::migration::application::{Application, AutoMigrate, Start, Switch};
use crate::migration::declaration::{
    Basis, Check, Declaration, Impact, MigrationStep, Operation, Phase, Scope, Shape, Trigger,
};
use crate::migration::isolation::Isolation;
use crate::migration::vector::Carrier;
use crate::migration::{Component, Migrations};

/// The declarations of the module `module` in their one text.
#[must_use]
pub fn text(module: &'static str, declared: &Migrations) -> String {
    let mut components: Vec<String> = declared
        .components()
        .iter()
        .map(|component| {
            let mut block = String::new();
            write_component(&mut block, component);
            let mut migrations: Vec<String> = component
                .migrations()
                .iter()
                .map(|migration| {
                    let mut block = String::new();
                    line(
                        &mut block,
                        &["migration", &migration.id(module).to_string()],
                    );
                    write_declaration(&mut block, migration.declaration());
                    block
                })
                .collect();
            migrations.sort_unstable();
            block.extend(migrations);
            block
        })
        .collect();
    components.sort_unstable();
    let mut applications: Vec<String> = declared
        .applications()
        .iter()
        .map(|application| {
            let mut block = String::new();
            write_application(&mut block, application);
            block
        })
        .collect();
    applications.sort_unstable();
    let mut isolations: Vec<String> = declared
        .isolations()
        .iter()
        .map(|isolation| {
            let mut block = String::new();
            write_isolation(&mut block, isolation);
            block
        })
        .collect();
    isolations.sort_unstable();
    components
        .into_iter()
        .chain(applications)
        .chain(isolations)
        .collect()
}

/// One line of `fields`, each written as it is.
fn line(text: &mut String, fields: &[&str]) {
    text.push_str(&fields.join("\t"));
    text.push('\n');
}

/// A text written by hand, escaped: a backslash, a tab and a line feed as
/// `\\`, `\t` and `\n`, and nothing else, so that a text has one spelling
/// and no field runs into the next -- the one escaping of every canonical
/// text of migrations, the plan's among them.
#[must_use]
pub fn escaped(hand: &str) -> String {
    let mut escaped = String::with_capacity(hand.len());
    for character in hand.chars() {
        match character {
            '\\' => escaped.push_str("\\\\"),
            '\t' => escaped.push_str("\\t"),
            '\n' => escaped.push_str("\\n"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn write_component(text: &mut String, component: &Component) {
    let rules = component.compatibility();
    line(
        text,
        &[
            "component",
            &component.name().to_string(),
            rules.skipping.word(),
            &rules.mixed.to_string(),
        ],
    );
    for floor in rules.floors {
        line(
            text,
            &["floor", &floor.to.to_string(), &floor.at_least.to_string()],
        );
    }
    for denied in rules.denied {
        line(
            text,
            &[
                "denied",
                &denied.generation.to_string(),
                &escaped(denied.advisory),
            ],
        );
    }
    line(text, &["source", &escaped(rules.source)]);
    if let Some(Carrier::Package { name, granularity }) = component.carrier() {
        line(text, &["carried-by", "package", name, granularity.word()]);
    }
    if let Some(pin) = component.pin() {
        line(
            text,
            &["pinned", &escaped(pin.version), &pin.first.to_string()],
        );
    }
}

fn write_declaration(text: &mut String, declaration: &Declaration) {
    let trigger = match declaration.trigger {
        Trigger::Version => "version".to_owned(),
        Trigger::Topology(predicate) => format!("topology\t{predicate}"),
        Trigger::Feature(feature) => format!("feature\t{feature}"),
    };
    line(text, &["trigger", &trigger]);
    let scope = match declaration.scope {
        Scope::Unit => "unit".to_owned(),
        Scope::Group { kind, members } => format!("group\t{}\t{members}", kind.word()),
        Scope::Cluster => "cluster".to_owned(),
        Scope::Site => "site".to_owned(),
        Scope::Project => "project".to_owned(),
    };
    line(text, &["scope", &scope]);
    let shape = match declaration.shape {
        Shape::Rolling => "rolling".to_owned(),
        Shape::Collective { exclusive: false } => "collective\tonline".to_owned(),
        Shape::Collective { exclusive: true } => "collective\texclusive".to_owned(),
        Shape::Background(throttle) => {
            format!("background\t{}\t{}", throttle.batch, throttle.interval)
        }
    };
    line(text, &["shape", &shape]);
    match declaration.phase {
        Phase::Contract {
            completes: Some(expand),
        } => line(
            text,
            &["phase", "contract", "completes", &expand.to_string()],
        ),
        phase => line(text, &["phase", phase.word()]),
    }
    line(text, &["reversibility", declaration.reversibility.word()]);
    for predicate in &declaration.preconditions {
        line(text, &["precondition", &predicate.to_string()]);
    }
    for step in &declaration.steps {
        write_step(text, step);
    }
    for &check in &declaration.verification {
        let (kind, name) = check_fields(check);
        line(text, &["check", kind, &name]);
    }
    let class = declaration.impact.class().word();
    match declaration.impact {
        Impact::Invisible { claim } => line(text, &["impact", class, &claim.to_string()]),
        Impact::Pause(model) | Impact::Outage(model) => {
            let (least, most) = (model.least().to_string(), model.most().to_string());
            match model.basis() {
                Basis::Modelled => line(text, &["impact", class, &least, &most, "modelled"]),
                Basis::Measured { claim } => line(
                    text,
                    &[
                        "impact",
                        class,
                        &least,
                        &most,
                        "measured",
                        &claim.to_string(),
                    ],
                ),
            }
        }
    }
    line(text, &["on-failure", declaration.on_failure.word()]);
}

fn write_step(text: &mut String, step: &MigrationStep) {
    let mut fields = vec![
        "step".to_owned(),
        step.limit.duration().as_secs().to_string(),
        step.operation.word().to_owned(),
    ];
    match step.operation {
        Operation::SqlApply { table } => fields.push(table.to_string()),
        Operation::K8sStorageVersionMigration { resource } => fields.push(resource.to_string()),
        Operation::JobRun(job) => fields.extend([
            job.image.to_string(),
            job.role.to_string(),
            job.marker.to_string(),
        ]),
        Operation::Drain
        | Operation::CnpgSwitchover
        | Operation::CnpgMajorUpgrade
        | Operation::CnpgBackup
        | Operation::ZfsSnapshot
        | Operation::ZfsRollback
        | Operation::ZpoolRaiseCompatibility
        | Operation::S3Recode
        | Operation::VrrpDemote
        | Operation::ImageHop => {}
    }
    line(text, &fields.iter().map(String::as_str).collect::<Vec<_>>());
    if let Some(reason) = step.limit.why() {
        line(text, &["because", &escaped(reason)]);
    }
    if let Operation::JobRun(job) = step.operation {
        for argument in job.command {
            line(text, &["argument", &escaped(argument)]);
        }
    }
}

/// A check's kind and name, as a line writes them.
fn check_fields(check: Check) -> (&'static str, String) {
    match check {
        Check::Claim(claim) => ("claim", claim.to_string()),
        Check::Invariant(name) => ("invariant", name.to_string()),
    }
}

fn write_application(text: &mut String, application: &Application) {
    let name = application.name().to_string();
    match application.start() {
        Start::Plain => line(text, &["application", &name, "plain"]),
        Start::Migrates(AutoMigrate::Unavoidable) => {
            line(text, &["application", &name, "migrates", "unavoidable"]);
        }
        Start::Migrates(AutoMigrate::DisabledBy { switch, migration }) => {
            let migration = migration.to_string();
            let mut fields = vec![
                "application".to_owned(),
                name,
                "migrates".to_owned(),
                "disabled-by".to_owned(),
            ];
            match switch {
                Switch::Environment { variable, value } => {
                    fields.extend(["environment".to_owned(), escaped(variable), escaped(value)]);
                }
                Switch::Flag(flag) => fields.extend(["flag".to_owned(), escaped(flag)]),
            }
            fields.extend(["runs".to_owned(), migration]);
            line(text, &fields.iter().map(String::as_str).collect::<Vec<_>>());
        }
    }
}

fn write_isolation(text: &mut String, isolation: &Isolation) {
    let (kind, name) = check_fields(isolation.verified());
    let mut fields = vec![
        "isolation".to_owned(),
        isolation.role().to_string(),
        isolation.isolate().word().to_owned(),
        kind.to_owned(),
        name,
    ];
    match isolation.rejoin() {
        Some(rejoin) => {
            let (kind, name) = check_fields(rejoin);
            fields.extend(["rejoins".to_owned(), kind.to_owned(), name]);
        }
        None => fields.push("stays-out".to_owned()),
    }
    line(text, &fields.iter().map(String::as_str).collect::<Vec<_>>());
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::{Just, Strategy, prop_assert_eq, prop_oneof, proptest};

    use super::{escaped, text};
    use crate::limit::Limit;
    use crate::migration::application::{Application, AutoMigrate, Start, Switch};
    use crate::migration::declaration::{
        Basis, Check, CostModel, Declaration, FailurePolicy, GroupKind, Image, Impact, Job, Marker,
        Migration, MigrationStep, Operation, Phase, Predicate, Reversibility, Scope, Shape,
        Throttle, Trigger,
    };
    use crate::migration::isolation::{Isolate, Isolation};
    use crate::migration::names::{Generation, Identifier, Name, Percent};
    use crate::migration::rules::{Compatibility, Denied, Floor, Mixed, Skipping};
    use crate::migration::vector::{Carrier, Granularity};
    use crate::migration::{Component, Migrations, Pin};

    const DIGEST: &str = "registry.example/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const RULES: Compatibility = Compatibility {
        skipping: Skipping::OneStep,
        floors: &[Floor {
            to: Generation::of(&[3, 6]),
            at_least: Generation::of(&[3, 5, 32]),
        }],
        denied: &[Denied {
            generation: Generation::of(&[3, 7]),
            advisory: "upstream:\tnot\nrecommended \\ ever",
        }],
        mixed: Mixed::n_minus(1),
        source: "a test's",
    };

    /// The component `store`, atomos's own.
    fn store() -> Component {
        Component::new(Name::new("store"), Compatibility::OWN)
    }

    /// `migration` alone, of its component `store`.
    fn alone(migration: &Migration) -> Migrations {
        Migrations::new().component(store().migration(migration.declaration().clone()))
    }

    fn job() -> Job {
        Job {
            image: Image::new(DIGEST),
            command: &["app", "migrate --all"],
            role: Name::new("app-migrator"),
            marker: Marker::SchemaRow {
                table: Identifier::new("app_migrations"),
            },
        }
    }

    fn sample() -> Migrations {
        let upgrade = Migration::declare(
            Name::new("etcd"),
            Declaration {
                from: Generation::of(&[3, 5]),
                to: Generation::of(&[3, 6]),
                name: Name::new("job"),
                trigger: Trigger::Feature(Name::new("audit")),
                scope: Scope::Group {
                    kind: GroupKind::Etcd,
                    members: NonZeroU32::new(3).unwrap(),
                },
                shape: Shape::Collective { exclusive: true },
                phase: Phase::Contract {
                    completes: Some(Name::new("widen")),
                },
                reversibility: Reversibility::Snapshotted,
                preconditions: vec![
                    Predicate::FreeCapacity {
                        percent: Percent::new(20),
                    },
                    Predicate::MembersHealthy,
                ],
                steps: vec![
                    MigrationStep {
                        operation: Operation::CnpgBackup,
                        limit: Limit::long(7200, "a base backup\tof everything"),
                    },
                    MigrationStep {
                        operation: Operation::JobRun(job()),
                        limit: Limit::minutes(10),
                    },
                    MigrationStep {
                        operation: Operation::SqlApply {
                            table: Identifier::new("schema_migrations"),
                        },
                        limit: Limit::seconds(90),
                    },
                ],
                verification: vec![
                    Check::Claim(Name::new("serves")),
                    Check::Invariant(Name::new("rows-kept")),
                ],
                impact: Impact::Outage(CostModel::new(
                    60,
                    600,
                    Basis::Measured {
                        claim: Name::new("upgrade-timed"),
                    },
                )),
                on_failure: FailurePolicy::Restore,
            },
        )
        .unwrap();
        let widen = Migration::declare(
            Name::new("etcd"),
            Declaration {
                from: Generation::of(&[3, 5]),
                to: Generation::of(&[3, 6]),
                name: Name::new("widen"),
                trigger: Trigger::Version,
                scope: Scope::Unit,
                shape: Shape::Rolling,
                phase: Phase::Expand,
                reversibility: Reversibility::Compatible,
                preconditions: Vec::new(),
                steps: vec![MigrationStep {
                    operation: Operation::ImageHop,
                    limit: Limit::minutes(20),
                }],
                verification: Vec::new(),
                impact: Impact::Pause(CostModel::new(5, 50, Basis::Modelled)),
                on_failure: FailurePolicy::Revert,
            },
        )
        .unwrap();
        around(Migrations::new())
            .component(
                Component::new(Name::new("etcd"), RULES)
                    .carried_by(Carrier::Package {
                        name: "etcd-server",
                        granularity: Granularity::Minor,
                    })
                    .pinned(Pin {
                        version: "3.6.5\tbuild",
                        first: Generation::of(&[3, 5]),
                    })
                    .migration(widen.declaration().clone())
                    .migration(upgrade.declaration().clone()),
            )
            .component(Component::new(Name::new("audit-log"), Compatibility::OWN))
    }

    /// `migrations`, and the sample's applications and isolations, each set
    /// declared out of the order the text writes it in.
    fn around(migrations: Migrations) -> Migrations {
        migrations
            .isolation(Isolation::new(
                Name::new("vm-set-instance"),
                Isolate::Replace,
                Check::Claim(Name::new("replacement-ready")),
                None,
            ))
            .isolation(Isolation::new(
                Name::new("cnpg-primary"),
                Isolate::CnpgSwitchover,
                Check::Claim(Name::new("replica-promoted")),
                Some(Check::Invariant(Name::new("streams-with-no-lag"))),
            ))
            .application(Application::new(
                Name::new("wiki"),
                Start::Migrates(AutoMigrate::DisabledBy {
                    switch: Switch::Environment {
                        variable: "SKIP",
                        value: "1",
                    },
                    migration: Name::new("job"),
                }),
            ))
            .application(Application::new(Name::new("forum"), Start::Plain))
            .application(Application::new(
                Name::new("mail"),
                Start::Migrates(AutoMigrate::DisabledBy {
                    switch: Switch::Flag("--no-migrate"),
                    migration: Name::new("job"),
                }),
            ))
            .application(Application::new(
                Name::new("chat"),
                Start::Migrates(AutoMigrate::Unavoidable),
            ))
    }

    /// Verifies: REQ-MIGRATIONS-13. Technique: partition. Oracle: approved.
    #[test]
    fn a_module_s_declarations_are_written_as_the_form_says() {
        // Oracle: the form in this module's documentation, written out by
        // hand.
        let own = escaped(Compatibility::OWN.source);
        let expected = format!(
            "component\taudit-log\tfree\tn-minus 1\n\
             source\t{own}\n\
             component\tetcd\tone-step\tn-minus 1\n\
             floor\t3.6\t3.5.32\n\
             denied\t3.7\tupstream:\\tnot\\nrecommended \\\\ ever\n\
             source\ta test's\n\
             carried-by\tpackage\tetcd-server\tminor\n\
             pinned\t3.6.5\\tbuild\t3.5\n\
             migration\tkit/etcd/3.5->3.6/job\n\
             trigger\tfeature\taudit\n\
             scope\tgroup\tetcd\t3\n\
             shape\tcollective\texclusive\n\
             phase\tcontract\tcompletes\twiden\n\
             reversibility\tsnapshotted\n\
             precondition\tfree-capacity\t20\n\
             precondition\tmembers-healthy\n\
             step\t7200\tcnpg.backup\n\
             because\ta base backup\\tof everything\n\
             step\t600\tjob.run\t{DIGEST}\tapp-migrator\tschema-row\tapp_migrations\n\
             argument\tapp\n\
             argument\tmigrate --all\n\
             step\t90\tsql.apply\tschema_migrations\n\
             check\tclaim\tserves\n\
             check\tinvariant\trows-kept\n\
             impact\toutage\t60\t600\tmeasured\tupgrade-timed\n\
             on-failure\trestore\n\
             migration\tkit/etcd/3.5->3.6/widen\n\
             trigger\tversion\n\
             scope\tunit\n\
             shape\trolling\n\
             phase\texpand\n\
             reversibility\tcompatible\n\
             step\t1200\timage.hop\n\
             impact\tpause\t5\t50\tmodelled\n\
             on-failure\trevert\n\
             application\tchat\tmigrates\tunavoidable\n\
             application\tforum\tplain\n\
             application\tmail\tmigrates\tdisabled-by\tflag\t--no-migrate\truns\tjob\n\
             application\twiki\tmigrates\tdisabled-by\tenvironment\tSKIP\t1\truns\tjob\n\
             isolation\tcnpg-primary\tcnpg.switchover\tclaim\treplica-promoted\trejoins\t\
             invariant\tstreams-with-no-lag\n\
             isolation\tvm-set-instance\treplace\tclaim\treplacement-ready\tstays-out\n"
        );
        assert_eq!(text("kit", &sample()), expected);
    }

    /// Verifies: REQ-MIGRATIONS-13. Technique: partition. Oracle: specification.
    #[test]
    fn every_trigger_scope_shape_and_phase_is_written_on_its_line() {
        // Partition: each variant of the fields a line is written for, in
        // a migration every rule admits; oracle: the form in this module's
        // documentation.
        let written = |trigger, scope, shape, phase| {
            let migration = Migration::declare(
                Name::new("store"),
                Declaration {
                    from: Generation::of(&[1]),
                    to: Generation::of(&[2]),
                    name: Name::new("change"),
                    trigger,
                    scope,
                    shape,
                    phase,
                    reversibility: Reversibility::Compatible,
                    preconditions: Vec::new(),
                    steps: vec![MigrationStep {
                        operation: Operation::K8sStorageVersionMigration {
                            resource: Identifier::new("ingresses.networking.k8s.io"),
                        },
                        limit: Limit::seconds(30),
                    }],
                    verification: Vec::new(),
                    impact: Impact::Pause(CostModel::new(1, 2, Basis::Modelled)),
                    on_failure: FailurePolicy::Hold,
                },
            )
            .unwrap();
            let text = text("kit", &alone(&migration));
            text.lines().skip(3).take(4).collect::<Vec<_>>().join("|")
        };
        let online = Shape::Collective { exclusive: false };
        assert_eq!(
            written(
                Trigger::Topology(Predicate::StripeChanged),
                Scope::Cluster,
                online,
                Phase::Convert
            ),
            "trigger\ttopology\tstripe-changed|scope\tcluster|shape\tcollective\tonline|phase\tconvert"
        );
        let every = text(
            "kit",
            &alone(
                &Migration::declare(
                    Name::new("store"),
                    Declaration {
                        from: Generation::of(&[1]),
                        to: Generation::of(&[2]),
                        name: Name::new("change"),
                        trigger: Trigger::Version,
                        scope: Scope::Site,
                        shape: Shape::Background(Throttle {
                            batch: NonZeroU32::new(500).unwrap(),
                            interval: NonZeroU32::new(2).unwrap(),
                        }),
                        phase: Phase::Convert,
                        reversibility: Reversibility::Irreversible,
                        preconditions: Vec::new(),
                        steps: vec![MigrationStep {
                            operation: Operation::S3Recode,
                            limit: Limit::seconds(30),
                        }],
                        verification: Vec::new(),
                        impact: Impact::Pause(CostModel::new(1, 2, Basis::Modelled)),
                        on_failure: FailurePolicy::Hold,
                    },
                )
                .unwrap(),
            ),
        );
        assert!(
            every.contains("scope\tsite\nshape\tbackground\t500\t2\n"),
            "{every}"
        );
        assert!(
            written(
                Trigger::Version,
                Scope::Project,
                Shape::Rolling,
                Phase::Contract { completes: None }
            )
            .ends_with("scope\tproject|shape\trolling|phase\tcontract")
        );
    }

    /// Verifies: REQ-MIGRATIONS-13. Technique: partition. Oracle: specification.
    #[test]
    fn an_invisible_step_of_a_resource_is_written_with_its_claim_and_resource() {
        let migration = Migration::declare(
            Name::new("store"),
            Declaration {
                from: Generation::of(&[1]),
                to: Generation::of(&[2]),
                name: Name::new("change"),
                trigger: Trigger::Version,
                scope: Scope::Group {
                    kind: GroupKind::Replicas,
                    members: NonZeroU32::MIN.saturating_add(2),
                },
                shape: Shape::Rolling,
                phase: Phase::Expand,
                reversibility: Reversibility::Compatible,
                preconditions: Vec::new(),
                steps: vec![MigrationStep {
                    operation: Operation::K8sStorageVersionMigration {
                        resource: Identifier::new("ingresses.networking.k8s.io"),
                    },
                    limit: Limit::seconds(30),
                }],
                verification: Vec::new(),
                impact: Impact::Invisible {
                    claim: Name::new("under-load"),
                },
                on_failure: FailurePolicy::Hold,
            },
        )
        .unwrap();
        let written = text("kit", &alone(&migration));
        assert!(
            written
                .contains("step\t30\tk8s.storage_version_migration\tingresses.networking.k8s.io\n"),
            "{written}"
        );
        assert!(
            written.contains("impact\tinvisible\tunder-load\n"),
            "{written}"
        );
    }

    /// Verifies: REQ-MIGRATIONS-13. Technique: partition. Oracle: specification.
    #[test]
    fn escaping_spells_each_hand_written_text_once() {
        // Partition: the three escaped characters, and every other one kept.
        assert_eq!(escaped("a\\b\tc\nd"), "a\\\\b\\tc\\nd");
        assert_eq!(escaped("plain: text, -1"), "plain: text, -1");
        assert!(!escaped("x\ty\nz").contains(['\t', '\n']));
    }

    fn any_scope() -> impl Strategy<Value = Scope> {
        prop_oneof![
            Just(Scope::Unit),
            Just(Scope::Cluster),
            Just(Scope::Site),
            Just(Scope::Project),
            (2_u32..4).prop_map(|members| Scope::Group {
                kind: GroupKind::ObjectStore,
                members: NonZeroU32::new(members).unwrap(),
            }),
            Just(Scope::Group {
                kind: GroupKind::RouterPair,
                members: NonZeroU32::new(2).unwrap(),
            }),
            Just(Scope::Group {
                kind: GroupKind::Replicas,
                members: NonZeroU32::new(2).unwrap(),
            }),
        ]
    }

    fn any_trigger() -> impl Strategy<Value = Trigger> {
        prop_oneof![
            Just(Trigger::Version),
            Just(Trigger::Topology(Predicate::StripeChanged)),
            Just(Trigger::Feature(Name::new("audit"))),
        ]
    }

    fn any_step() -> impl Strategy<Value = MigrationStep> {
        let operation = prop_oneof![
            Just(Operation::Drain),
            Just(Operation::CnpgSwitchover),
            Just(Operation::CnpgMajorUpgrade),
            Just(Operation::CnpgBackup),
            Just(Operation::ZfsSnapshot),
            Just(Operation::SqlApply {
                table: Identifier::new("schema_migrations")
            }),
            Just(Operation::SqlApply {
                table: Identifier::new("app_migrations")
            }),
            Just(Operation::JobRun(job())),
            Just(Operation::JobRun(Job {
                command: &["app", "migrate", "--all"],
                ..job()
            })),
            Just(Operation::JobRun(Job {
                marker: Marker::BlobForm,
                ..job()
            })),
            Just(Operation::ZfsRollback),
            Just(Operation::ZpoolRaiseCompatibility),
            Just(Operation::K8sStorageVersionMigration {
                resource: Identifier::new("ingresses.networking.k8s.io")
            }),
            Just(Operation::S3Recode),
            Just(Operation::VrrpDemote),
            Just(Operation::ImageHop),
        ];
        let limit = prop_oneof![
            (1_u64..3).prop_map(Limit::seconds),
            Just(Limit::long(3600, "one")),
            Just(Limit::long(3600, "two")),
        ];
        (operation, limit).prop_map(|(operation, limit)| MigrationStep { operation, limit })
    }

    fn any_impact() -> impl Strategy<Value = Impact> {
        prop_oneof![
            Just(Impact::Pause(CostModel::new(1, 2, Basis::Modelled))),
            Just(Impact::Pause(CostModel::new(1, 3, Basis::Modelled))),
            Just(Impact::Outage(CostModel::new(1, 2, Basis::Modelled))),
            Just(Impact::Outage(CostModel::new(
                1,
                2,
                Basis::Measured {
                    claim: Name::new("timed")
                }
            ))),
            Just(Impact::Invisible {
                claim: Name::new("under-load")
            }),
        ]
    }

    fn any_declaration() -> impl Strategy<Value = Declaration> {
        (
            (0_u32..2, 2_u32..4, any_trigger(), any_scope()),
            prop_oneof![
                Just(Shape::Rolling),
                Just(Shape::Collective { exclusive: false }),
                Just(Shape::Collective { exclusive: true }),
                (1_u32..3).prop_map(|batch| Shape::Background(Throttle {
                    batch: NonZeroU32::new(batch).unwrap(),
                    interval: NonZeroU32::MIN,
                })),
            ],
            prop_oneof![
                Just(Phase::Expand),
                Just(Phase::Contract { completes: None }),
                Just(Phase::Contract {
                    completes: Some(Name::new("widen"))
                }),
                Just(Phase::Convert),
            ],
            prop_oneof![
                Just(Reversibility::Compatible),
                Just(Reversibility::Checkpointed),
                Just(Reversibility::Snapshotted),
                Just(Reversibility::Irreversible),
            ],
            proptest::collection::vec(any_step(), 1..3),
            proptest::collection::vec(
                prop_oneof![
                    Just(Check::Claim(Name::new("serves"))),
                    Just(Check::Invariant(Name::new("serves")))
                ],
                0..2,
            ),
            any_impact(),
            prop_oneof![
                Just(FailurePolicy::Hold),
                Just(FailurePolicy::Revert),
                Just(FailurePolicy::Restore)
            ],
            proptest::collection::vec(
                prop_oneof![
                    Just(Predicate::BackupVerified),
                    Just(Predicate::FreeCapacity {
                        percent: Percent::new(5),
                    })
                ],
                0..2,
            ),
        )
            .prop_map(
                |(
                    (from, to, trigger, scope),
                    shape,
                    phase,
                    reversibility,
                    steps,
                    verification,
                    impact,
                    on_failure,
                    preconditions,
                )| Declaration {
                    from: Generation::of(&[from]),
                    to: Generation::of(&[to]),
                    name: Name::new("change"),
                    trigger,
                    scope,
                    shape,
                    phase,
                    reversibility,
                    preconditions,
                    steps,
                    verification,
                    impact,
                    on_failure,
                },
            )
    }

    fn any_rules() -> impl Strategy<Value = Compatibility> {
        /// A denial whose advisory holds a tab, and the one cut before it.
        const TABBED: &[Denied] = &[Denied {
            generation: Generation::of(&[3, 7]),
            advisory: "upstream:\tnot",
        }];
        const CUT: &[Denied] = &[Denied {
            generation: Generation::of(&[3, 7]),
            advisory: "upstream:",
        }];
        prop_oneof![
            Just(Compatibility::OWN),
            Just(RULES),
            Just(Compatibility {
                floors: &[],
                ..RULES
            }),
            Just(Compatibility {
                denied: TABBED,
                ..RULES
            }),
            Just(Compatibility {
                denied: CUT,
                ..RULES
            }),
        ]
    }

    fn any_start() -> impl Strategy<Value = Start> {
        prop_oneof![
            Just(Start::Plain),
            Just(Start::Migrates(AutoMigrate::Unavoidable)),
            Just(Start::Migrates(AutoMigrate::DisabledBy {
                switch: Switch::Flag("--no-migrate"),
                migration: Name::new("job"),
            })),
            Just(Start::Migrates(AutoMigrate::DisabledBy {
                switch: Switch::Flag("--no-migrate"),
                migration: Name::new("other-job"),
            })),
            Just(Start::Migrates(AutoMigrate::DisabledBy {
                switch: Switch::Environment {
                    variable: "SKIP",
                    value: "1",
                },
                migration: Name::new("job"),
            })),
            Just(Start::Migrates(AutoMigrate::DisabledBy {
                switch: Switch::Environment {
                    variable: "SKIP",
                    value: "1\t",
                },
                migration: Name::new("job"),
            })),
        ]
    }

    /// A role's isolation, as its fields: whether the role is the node's
    /// (else the primary's), the isolation, its verification and its
    /// rejoin.
    type Row = (bool, Isolate, Check, Option<Check>);

    fn any_row() -> impl Strategy<Value = Row> {
        let check = || {
            prop_oneof![
                Just(Check::Claim(Name::new("ready"))),
                Just(Check::Invariant(Name::new("ready"))),
                Just(Check::Claim(Name::new("caught-up"))),
            ]
        };
        (
            proptest::bool::ANY,
            prop_oneof![
                Just(Isolate::Drain),
                Just(Isolate::CnpgSwitchover),
                Just(Isolate::Move),
            ],
            check(),
            proptest::option::of(check()),
        )
    }

    /// Where a build carries a component, or nowhere.
    fn any_carrier() -> impl Strategy<Value = Option<Carrier>> {
        proptest::option::of(
            (
                prop_oneof![Just("store-server"), Just("store-tools")],
                prop_oneof![
                    Just(Granularity::Major),
                    Just(Granularity::Minor),
                    Just(Granularity::Patch)
                ],
            )
                .prop_map(|(name, granularity)| Carrier::Package { name, granularity }),
        )
    }

    /// The release of a component's carrier a module's code pins, or none:
    /// one whose spelling holds a tab, the one cut before it, and another
    /// first generation.
    fn any_pin() -> impl Strategy<Value = Option<Pin>> {
        let pin = |version, first| Just(Some(Pin { version, first }));
        prop_oneof![
            Just(None),
            pin("3.6.5", Generation::of(&[3, 5])),
            pin("3.6.5\t", Generation::of(&[3, 5])),
            pin("3.6.5", Generation::of(&[3, 6])),
        ]
    }

    /// A module's declarations: a component of `rules`, carried by
    /// `carrier` and pinned at `pin`, the applications `starts` names and
    /// the isolations of `rows`.
    fn declared(
        (rules, carrier, pin): (Compatibility, Option<Carrier>, Option<Pin>),
        starts: &[(bool, Start)],
        rows: &[Row],
    ) -> Migrations {
        let component = Component::new(Name::new("store"), rules);
        let component = match carrier {
            Some(carrier) => component.carried_by(carrier),
            None => component,
        };
        let component = match pin {
            Some(pin) => component.pinned(pin),
            None => component,
        };
        let migrations = starts.iter().fold(
            Migrations::new().component(component),
            |migrations, &(wiki, start)| {
                let name = if wiki { "wiki" } else { "chat" };
                migrations.application(Application::new(Name::new(name), start))
            },
        );
        rows.iter().fold(
            migrations,
            |migrations, &(node, isolate, verified, rejoin)| {
                let role = if node {
                    "kubernetes-node"
                } else {
                    "cnpg-primary"
                };
                migrations.isolation(Isolation::new(Name::new(role), isolate, verified, rejoin))
            },
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-MIGRATIONS-13, REQ-MIGRATIONS-19. Technique: property. Oracle: relation.
        #[test]
        fn two_modules_rules_applications_and_isolations_are_written_alike_exactly_when_equal(
            one in (
                (any_rules(), any_carrier(), any_pin()),
                proptest::collection::vec((proptest::bool::ANY, any_start()), 0..3),
                proptest::collection::vec(any_row(), 0..3),
            ),
            other in (
                (any_rules(), any_carrier(), any_pin()),
                proptest::collection::vec((proptest::bool::ANY, any_start()), 0..3),
                proptest::collection::vec(any_row(), 0..3),
            ),
        ) {
            // Property; oracle: what the plan's digest needs of its input --
            // equal step rules, carriers, pinned releases, applications and
            // isolations give equal bytes, and different ones different
            // bytes, whatever order the applications and isolations were
            // declared in.
            let sorted = |starts: &[(bool, Start)], rows: &[Row]| {
                let (mut starts, mut rows) = (starts.to_vec(), rows.to_vec());
                starts.sort_unstable();
                rows.sort_unstable();
                (starts, rows)
            };
            let equal = one.0 == other.0 && sorted(&one.1, &one.2) == sorted(&other.1, &other.2);
            prop_assert_eq!(
                text("kit", &declared(one.0, &one.1, &one.2))
                    == text("kit", &declared(other.0, &other.1, &other.2)),
                equal
            );
        }

        /// Verifies: REQ-MIGRATIONS-13. Technique: property. Oracle: relation.
        #[test]
        fn two_declarations_are_written_alike_exactly_when_they_are_equal(
            one in any_declaration(),
            other in any_declaration(),
        ) {
            // Property; oracle: what the plan's digest needs of its input
            // (section 2.5) -- equal values give equal bytes, and different
            // values different bytes.
            let written = |declaration: &Declaration| {
                Migration::declare(Name::new("store"), declaration.clone())
                    .ok()
                    .map(|migration| text("kit", &alone(&migration)))
            };
            if let (Some(a), Some(b)) = (written(&one), written(&other)) {
                prop_assert_eq!(a == b, one == other);
            }
        }

        /// Verifies: REQ-MIGRATIONS-13. Technique: metamorphic. Oracle: relation.
        #[test]
        fn the_text_does_not_depend_on_the_order_things_are_declared_in(
            declarations in proptest::collection::vec(any_declaration(), 0..4),
        ) {
            // Metamorphic: the same declarations in reverse are the same
            // bytes.
            let migrations: Vec<Migration> = declarations
                .into_iter()
                .enumerate()
                .filter_map(|(index, mut declaration)| {
                    declaration.name = [Name::new("a"), Name::new("b"), Name::new("c"), Name::new("d")][index];
                    Migration::declare(Name::new("store"), declaration).ok()
                })
                .collect();
            let forward = migrations.iter().fold(store(), |component, migration| {
                component.migration(migration.declaration().clone())
            });
            let backward = migrations.iter().rev().fold(store(), |component, migration| {
                component.migration(migration.declaration().clone())
            });
            let (forward, backward) = (
                Migrations::new().component(forward),
                Migrations::new().component(backward),
            );
            prop_assert_eq!(text("kit", &forward), text("kit", &backward));
        }
    }
}
