// SPDX-License-Identifier: Apache-2.0

//! Deriving a plan, and the keys it hangs on.
//!
//! The acceptance criterion for this phase is that a plan is derived
//! reproducibly from a YAML file, so most of what is here is about the same
//! input producing the same plan — across runs, across the order modules were
//! registered in, and across everything that is not an input.

mod common;

use atomos_config::schema::Config;
use atomos_engine::keys::Key;
use atomos_engine::plan::{self, Auxiliary, Error};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error as ModuleError, Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::sources::Need;
use atomos_modulekit::step::Step;

use common::modules::Reads;

/// A module that turns each declared user into a step, so a plan has
/// something to be derived from without any real module existing; its
/// epoch is the registry's to give.
struct Users;

impl Module for Users {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("users")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Users {
    fn steps(&self, config: &Config, generated: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(config
            .users
            .iter()
            .map(|user| {
                let step = Step::new(
                    atomos_modulekit::module::ModuleId::new("users"),
                    format!("create {}", user.name.value),
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .with("name", &user.name.value)
                .with("shell", user.login_shell());
                // The machine's host key, where the build made one first.
                match generated.public("host") {
                    Some(key) => step.with("host", key),
                    None => step,
                }
            })
            .collect())
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// A module that contributes one step whatever the configuration says.
struct Always {
    id: &'static str,
    after: &'static [&'static str],
}

impl Module for Always {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new(self.id)
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        Box::leak(
            self.after
                .iter()
                .map(|&name| atomos_modulekit::module::ModuleId::new(name))
                .collect(),
        )
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Always {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("always"),
                "do the one thing",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .with("id", self.id),
        ])
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

const TWO_USERS: &str =
    "users:\n  - name: nick\n    service: false\n  - name: ada\n    service: false\n";

fn with_users(epoch: u8) -> Registry {
    Registry::new(vec![Box::new(Users)], move |_| {
        atomos_modulekit::registry::Derived::new([epoch; 32], false)
    })
    .expect("registers")
}

fn nothing() -> Auxiliary {
    Auxiliary::new()
}

#[test]
fn a_configuration_becomes_one_step_per_thing_it_asks_for() {
    let plan =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    assert_eq!(plan.len(), 2);
    assert!(!plan.is_empty());
    let summaries: Vec<&str> = plan
        .steps
        .iter()
        .map(|planned| planned.step.summary.as_str())
        .collect();
    assert_eq!(summaries, ["create nick", "create ada"]);
    assert!(
        plan.steps
            .iter()
            .all(|planned| planned.module == atomos_modulekit::module::ModuleId::new("users"))
    );
}

#[test]
fn what_the_build_generated_is_what_its_steps_are_planned_from() {
    // A host key the build made before it planned reaches the steps that say
    // it, and their keys: another key is another build.
    let generated =
        |key: &str| Auxiliary::generating(Generated::of([("host".to_owned(), key.to_owned())]));
    let planned = |aux: &Auxiliary| {
        plan::derive(&common::config(TWO_USERS), &with_users(1), aux).expect("a plan")
    };
    let one = planned(&generated("ssh-ed25519 AAAAone"));
    assert_eq!(
        one.steps[0].step.inputs.get("host").map(String::as_str),
        Some("ssh-ed25519 AAAAone")
    );
    assert_ne!(
        one.result(),
        planned(&generated("ssh-ed25519 AAAAother")).result()
    );
    assert_ne!(one.result(), planned(&nothing()).result());
}

/// Verifies: REQ-BUILD-727. Technique: scenario -- two builds that each make
/// the machine's key, and one handed the key the first made. Oracle:
/// decision 0013 (generated key material is made afresh unless the
/// operator gave it, its private half reaches the operator alone, its
/// public half the modules) and the primitivesplan study's §4.2 (generated
/// material has no key of its own: what a build made is never served to
/// another from a cache) -- on today's chained step keys, and on what a
/// resource's content key takes of it, the facts its module read
/// (`atomos_composition::key::resource`, whose own test holds that those
/// facts move the key).
#[test]
fn generated_material_has_no_key_and_only_its_public_half_keys_a_step() {
    use atomos_engine::material::{Given, Kind, Material, Want};
    use atomos_modulekit::declare::{Fact, Facts};

    let wanted = [Want {
        name: "host".to_owned(),
        comment: "root@gw".to_owned(),
        kind: Kind::Ssh,
    }];
    let planned = |material: &Material| {
        plan::derive(
            &common::config(TWO_USERS),
            &with_users(1),
            &Auxiliary::generating(material.generated()),
        )
        .expect("a plan")
    };
    let made = Material::produced(&wanted, &Given::new()).expect("a key");
    let one = planned(&made);
    assert_eq!(one.steps.len(), 2, "a step for each user");

    // Made afresh, so another build plans other keys: no step of one is
    // served from what the other kept.
    let afresh = Material::produced(&wanted, &Given::new()).expect("a key");
    let other = planned(&afresh);
    assert!(
        one.steps
            .iter()
            .all(|step| other.steps.iter().all(|kept| kept.key != step.key))
    );

    // Its private half is in no step, so in no key and in nothing kept.
    let (_, pair) = made.pairs().next().expect("one pair");
    assert!(
        one.steps.iter().all(|step| {
            !String::from_utf8_lossy(&step.step.canonical()).contains(pair.private())
        })
    );

    // Handed in by the operator, it is the same key, and the same plan.
    let mut given = Given::new();
    given.insert(
        "host".to_owned(),
        atomos_secret::SecretString::from(pair.private()),
    );
    let kept = Material::produced(&wanted, &given).expect("the key handed in");
    assert_eq!(planned(&kept), one);

    // What a content key takes of it: the facts a module read, the public
    // half alone -- another for each fresh build, the same for the key
    // handed in, and never the private half.
    let read: std::collections::BTreeSet<Fact> =
        [Fact::Generated("host".to_owned())].into_iter().collect();
    let facts = |material: &Material| Facts::new(material.generated()).values(&read);
    let made_facts = facts(&made);
    assert_ne!(made_facts, facts(&afresh));
    assert_eq!(made_facts, facts(&kept));
    assert_eq!(made_facts.values().flatten().count(), 1, "the public half");
    let private = pair.private().as_bytes();
    assert!(made_facts.values().flatten().all(|value| {
        !value.is_empty() && !value.windows(private.len()).any(|window| window == private)
    }));
}

#[test]
fn a_configuration_that_asks_for_nothing_plans_nothing() {
    let plan = plan::derive(&common::config(""), &with_users(1), &nothing()).expect("a plan");
    assert!(plan.is_empty());
    assert_eq!(
        plan.result(),
        Key::root(),
        "a build that does nothing leaves the empty tree, so the result is where it started"
    );
}

#[test]
fn the_same_configuration_gives_the_same_plan() {
    // The acceptance criterion for this phase, stated as a test.
    let first =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    let second =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    assert_eq!(first, second);
}

#[test]
fn the_order_modules_were_registered_in_does_not_reach_the_plan() {
    let build = |ids: [&'static str; 3]| {
        let registry = Registry::new(
            ids.into_iter()
                .map(|id| Box::new(Always { id, after: &[] }) as Box<dyn Module>)
                .collect(),
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("registers");
        plan::derive(&common::config(""), &registry, &nothing()).expect("a plan")
    };
    assert_eq!(
        build(["apt", "files", "systemd"]),
        build(["systemd", "apt", "files"])
    );
}

#[test]
fn a_declared_order_decides_which_steps_come_first() {
    let registry = Registry::new(
        vec![
            Box::new(Always {
                id: "files",
                after: &["apt"],
            }),
            Box::new(Always {
                id: "apt",
                after: &[],
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");

    let plan = plan::derive(&common::config(""), &registry, &nothing()).expect("a plan");
    let order: Vec<&str> = plan
        .steps
        .iter()
        .map(|planned| planned.module.word())
        .collect();
    assert_eq!(order, ["apt", "files"]);
}

// --- the keys ----------------------------------------------------------

#[test]
fn every_step_gets_a_key_of_its_own() {
    let plan =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    assert_ne!(plan.steps[0].key, plan.steps[1].key);
    assert_ne!(plan.steps[0].key, Key::root());
}

#[test]
fn a_key_depends_on_everything_before_it() {
    // A layer built on a different base is a different layer, whatever the
    // step itself did. So changing the first step has to change the second's
    // key, or the cache would serve a layer built on something else.
    let one = plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    let other = plan::derive(
        &common::config("users:\n  - name: nick\n    service: false\n    shell: /bin/sh\n  - name: ada\n    service: false\n"),
        &with_users(1),
        &nothing(),
    )
    .expect("a plan");

    assert_ne!(one.steps[0].key, other.steps[0].key, "the changed step");
    assert_ne!(
        one.steps[1].key, other.steps[1].key,
        "and everything after it"
    );
}

/// Verifies: REQ-BUILD-16. Technique: one change at the first step, the
/// second left as it was. Oracle: the own key is the key the step would
/// have as the first of a plan, which a plan of that step alone shows.
///
/// Two plans of one step tell whether the step itself changed or only a
/// step before it (`atomos diff`).
#[test]
fn a_step_s_own_key_changes_with_the_step_and_not_with_what_it_is_built_on() {
    let one = plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    let other = plan::derive(
        &common::config("users:\n  - name: nick\n    service: false\n    shell: /bin/sh\n  - name: ada\n    service: false\n"),
        &with_users(1),
        &nothing(),
    )
    .expect("a plan");
    assert_ne!(one.steps[0].own, other.steps[0].own, "the changed step");
    assert_eq!(
        one.steps[1].own, other.steps[1].own,
        "the step after it, built on another, is the same step"
    );
    let alone = plan::derive(
        &common::config("users:\n  - name: ada\n    service: false\n"),
        &with_users(1),
        &nothing(),
    )
    .expect("a plan");
    assert_eq!(one.steps[1].own, alone.steps[0].key);
    assert_eq!(
        alone.steps[0].own, alone.steps[0].key,
        "the first step's own key is its key"
    );
    let raised =
        plan::derive(&common::config(TWO_USERS), &with_users(2), &nothing()).expect("a plan");
    assert_ne!(
        one.steps[1].own, raised.steps[1].own,
        "its module's epoch is the step's own"
    );
}

#[test]
fn raising_a_modules_epoch_changes_its_keys_and_nothing_else_does() {
    let before =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    let after =
        plan::derive(&common::config(TWO_USERS), &with_users(2), &nothing()).expect("a plan");
    assert_ne!(before.steps[0].key, after.steps[0].key);

    // And the same epoch twice is the same key, so raising it is a decision
    // rather than something that happens on its own.
    let again =
        plan::derive(&common::config(TWO_USERS), &with_users(2), &nothing()).expect("a plan");
    assert_eq!(after, again);
}

#[test]
fn a_file_a_step_reads_reaches_its_key() {
    // Without this a step that copies a file would cache on the file's name,
    // and editing the file would leave the build serving the old contents.
    let plan_with = |contents: &[u8]| {
        let mut aux = Auxiliary::new();
        assert!(aux.is_empty());
        aux.insert(
            Need::file("./motd"),
            atomos_cryptography::digest::content(contents),
        );
        aux.insert(
            Need::file("./issue"),
            atomos_cryptography::digest::content(b"static"),
        );
        assert_eq!((aux.len(), aux.is_empty()), (2, false));

        let registry = Registry::new(
            vec![
                Box::new(Reads(vec![Need::file("./motd"), Need::file("./issue")])),
                Box::new(Users),
            ],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("and another");
        plan::derive(&common::config(TWO_USERS), &registry, &aux).expect("a plan")
    };

    let one = plan_with(b"hello");
    let other = plan_with(b"goodbye");
    assert_ne!(one.steps[0].key, other.steps[0].key);
    assert_ne!(
        one.steps[1].key, other.steps[1].key,
        "and the chain carries it forward"
    );
}

#[test]
fn the_order_a_module_names_what_it_reads_in_does_not_reach_the_key() {
    // Two steps that read the same things are one step, whichever order they
    // were named in.
    let plan_with = |order: [&'static str; 2]| {
        let mut aux = Auxiliary::new();
        aux.insert(
            Need::file("./motd"),
            atomos_cryptography::digest::content(b"hello"),
        );
        aux.insert(
            Need::file("./issue"),
            atomos_cryptography::digest::content(b"static"),
        );

        let registry = Registry::new(
            vec![Box::new(Reads(order.into_iter().map(Need::file).collect()))],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("one module");
        plan::derive(&common::config(TWO_USERS), &registry, &aux).expect("a plan")
    };
    // The keys, rather than the whole plan: the step still remembers the order
    // its module wrote, and what must not differ is what the cache looks the
    // result up by.
    assert_eq!(
        plan_with(["./motd", "./issue"]).steps[0].key,
        plan_with(["./issue", "./motd"]).steps[0].key
    );
}

#[test]
fn a_step_that_reads_something_nobody_gathered_is_refused() {
    // Keying it as if it read nothing is exactly the defect auxiliary inputs
    // exist to prevent, so the plan says so instead.
    let registry = Registry::new(
        vec![Box::new(Reads(vec![
            Need::file("./motd"),
            Need::file("./issue"),
        ]))],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("one module");

    let Err(error) = plan::derive(&common::config(TWO_USERS), &registry, &Auxiliary::new()) else {
        panic!("a step whose sources were never gathered cannot be keyed");
    };
    let rendered = error.to_string();
    assert!(rendered.contains("./motd"), "{rendered}");
    assert!(rendered.contains("do not match"), "{rendered}");
}

#[test]
fn a_key_renders_as_something_a_person_can_paste() {
    let key = Key::root();
    let rendered = key.to_string();
    assert_eq!(rendered.len(), 64);
    assert!(
        rendered
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_uppercase())
    );
    assert_eq!(key.bytes().len(), 32);
}

#[test]
fn the_root_is_not_a_value_something_could_arrive_at_by_accident() {
    // A key of zero is what an uninitialised buffer looks like.
    assert_ne!(*Key::root().bytes(), [0u8; 32]);
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_module_asking_for_the_same_work_twice_is_refused() {
    // The second would do nothing, and a plan that lists it says otherwise.
    struct Twice;
    impl Module for Twice {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("twice")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Twice {
        fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
            Ok(vec![
                Step::new(
                    atomos_modulekit::module::ModuleId::new("twice"),
                    "the one thing",
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .with("to", "/etc/motd"),
                Step::new(
                    atomos_modulekit::module::ModuleId::new("twice"),
                    "the one thing again",
                    atomos_modulekit::limit::Limit::minutes(1),
                )
                .with("to", "/etc/motd"),
            ])
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
            Ok(())
        }
    }

    let registry = Registry::new(vec![Box::new(Twice)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let Err(error) = plan::derive(&common::config(""), &registry, &nothing()) else {
        panic!("the same work twice should be refused");
    };
    assert!(
        matches!(
            error,
            Error::Duplicate { module, .. } if module.word() == "twice"
        ),
        "{}",
        atomos_error::said(&error)
    );
    assert!(
        error.to_string().contains("would do nothing"),
        "{}",
        atomos_error::said(&error)
    );
}

/// How the one step of [`OneStep`] comes to run programs, if it does.
#[derive(Debug, Clone, Copy)]
enum Runs {
    /// It installs a package by name.
    Installing,
    /// It writes anything dpkg writes, as the root is laid.
    Laying,
    /// Its module builds from source.
    Compiling,
    /// It writes in the build's own process, and runs nothing.
    Nothing,
}

/// A module of one step, which runs programs as [`Runs`] says, with the
/// room it was given, if any.
struct OneStep {
    runs: Runs,
    room: Option<atomos_modulekit::room::Room>,
}

impl Module for OneStep {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("running")
    }
    fn builds_from_source(&self, _: &Step) -> bool {
        matches!(self.runs, Runs::Compiling)
    }
    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for OneStep {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        let step = Step::new(
            atomos_modulekit::module::ModuleId::new("running"),
            "what runs",
            atomos_modulekit::limit::Limit::minutes(1),
        );
        let step = match self.runs {
            Runs::Installing => step.installs(["hello"]),
            Runs::Laying => step.writes_anything(),
            Runs::Compiling | Runs::Nothing => step,
        };
        Ok(vec![match self.room {
            Some(room) => step.bounded(room),
            None => step,
        }])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

/// Verifies: Q-308. Technique: partition (installing, laying, compiling, nothing; with a room, without). Oracle: specification (a step without a room is an error).
/// A step that runs programs declares how much they may write, as it
/// declares its limit, and there is no default to fall back on; a step that
/// runs none needs no room.
#[test]
fn a_step_that_runs_programs_and_says_nothing_of_their_room_is_refused_by_name() {
    let planned = |runs, room| {
        let registry = Registry::new(vec![Box::new(OneStep { runs, room })], |_| {
            atomos_modulekit::registry::Derived::new([1; 32], false)
        })
        .expect("registers");
        plan::derive(&common::config(""), &registry, &nothing())
    };
    for runs in [Runs::Installing, Runs::Laying, Runs::Compiling] {
        let Err(error) = planned(runs, None) else {
            panic!("{runs:?}: a step that runs programs without a room should be refused");
        };
        assert!(
            matches!(
                &error,
                Error::Roomless { module, summary, .. }
                    if module.word() == "running" && summary == "what runs"
            ),
            "{runs:?}: {}",
            atomos_error::said(&error)
        );
        assert!(
            error.to_string().contains("declares its room"),
            "{runs:?}: {}",
            atomos_error::said(&error)
        );
        let plan = planned(runs, Some(atomos_modulekit::room::Room::mebibytes(8, 64)))
            .expect("a step with its room is planned");
        assert_eq!(plan.steps.len(), 1, "{runs:?}");
    }
    let plan = planned(Runs::Nothing, None).expect("a step that runs nothing needs no room");
    assert_eq!(plan.steps.len(), 1);
}

#[test]
fn a_module_that_cannot_serve_the_configuration_says_so_by_name() {
    struct Refuses;
    impl Module for Refuses {
        fn id(&self) -> atomos_modulekit::module::ModuleId {
            atomos_modulekit::module::ModuleId::new("refuses")
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Refuses {
        fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
            Err(ModuleError::Unsupported {
                module: atomos_modulekit::module::ModuleId::new("refuses"),
                problem: "this needs a thing that does not exist".to_owned(),
            })
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
            Ok(())
        }
    }

    let registry = Registry::new(vec![Box::new(Refuses)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    let Err(error) = plan::derive(&common::config(""), &registry, &nothing()) else {
        panic!("a module that refuses should stop the plan");
    };
    assert!(
        atomos_error::said(&error).contains("refuses:"),
        "{}",
        atomos_error::said(&error)
    );
}

// --- reading a plan ----------------------------------------------------

#[test]
fn the_steps_one_module_contributed_can_be_asked_for() {
    let plan =
        plan::derive(&common::config(TWO_USERS), &with_users(1), &nothing()).expect("a plan");
    assert_eq!(
        plan::steps_of(&plan, atomos_modulekit::module::ModuleId::new("users")).len(),
        2
    );
    assert_eq!(
        plan::steps_of(&plan, atomos_modulekit::module::ModuleId::new("apt")),
        Vec::<&atomos_engine::plan::Planned>::new()
    );
}

#[test]
fn the_same_inputs_from_two_modules_are_two_keys() {
    // What a step's inputs say is the module's to interpret: two modules
    // handed the same words do different work, and one's layer served for the
    // other is a wrong image.
    let key = |module: &'static str| {
        let step = Step::new(
            atomos_modulekit::module::ModuleId::new(module),
            "do the one thing",
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .with("name", "gw");
        atomos_engine::keys::derive(Key::root(), &[1; 32], &step, &[])
    };
    assert_ne!(key("hostname"), key("identity"));
    assert_eq!(
        key("hostname"),
        key("hostname"),
        "and the same module, the same key"
    );
}

// --- the order, worked out ------------------------------------------------

/// A module whose one step declares what it reads and writes.
struct Touching {
    id: &'static str,
    after: &'static [&'static str],
    reads: &'static [&'static str],
    writes: &'static [&'static str],
}

impl Module for Touching {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new(self.id)
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        Box::leak(
            self.after
                .iter()
                .map(|&name| atomos_modulekit::module::ModuleId::new(name))
                .collect(),
        )
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Touching {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, ModuleError> {
        let step = Step::new(
            self.id(),
            format!("touch for {}", self.id),
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .reads_nothing();
        let step = self.reads.iter().fold(step, |step, path| {
            step.reads(atomos_modulekit::effects::Place::path(path))
        });
        Ok(vec![self.writes.iter().fold(step, |step, path| {
            step.writes(atomos_modulekit::effects::Place::path(path))
        })])
    }

    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), ModuleError> {
        Ok(())
    }
}

#[test]
fn a_step_runs_after_what_it_reads_whatever_the_names_say() {
    let registry = Registry::new(
        vec![
            Box::new(Touching {
                id: "a-reader",
                after: &[],
                reads: &["/etc/y"],
                writes: &["/etc/x"],
            }),
            Box::new(Touching {
                id: "z-writer",
                after: &[],
                reads: &[],
                writes: &["/etc/y"],
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let plan = plan::derive(&common::config(""), &registry, &nothing())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let order: Vec<&str> = plan
        .steps
        .iter()
        .map(|planned| planned.module.word())
        .collect();
    assert_eq!(order, ["z-writer", "a-reader"]);
}

#[test]
fn declarations_that_contradict_each_other_stop_the_plan_and_say_why() {
    // The reader's module says it comes before the writer's -- through the
    // writer's `after` -- and the reader reads what the writer writes.
    let registry = Registry::new(
        vec![
            Box::new(Touching {
                id: "reader",
                after: &[],
                reads: &["/etc/y"],
                writes: &["/etc/x"],
            }),
            Box::new(Touching {
                id: "writer",
                after: &["reader"],
                reads: &[],
                writes: &["/etc/y"],
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let Err(error) = plan::derive(&common::config(""), &registry, &nothing()) else {
        panic!("two declarations that cannot both hold");
    };
    let said = error.to_string();
    assert!(matches!(error, Error::Contradiction { .. }), "{said}");
    assert!(said.contains("\"touch for reader\" (reader) waits for \"touch for writer\" (writer), because it reads /etc/y"), "{said}");
    assert!(
        said.contains("because its module's `after` names the other's"),
        "{said}"
    );
    assert!(said.contains("nothing in the plan is guessed"), "{said}");
}

/// Verifies: REQ-UPDATE-194. Technique: partition (the same configuration
/// under another epoch; another configuration that reads nothing; a file a
/// step reads changed; its needs in another order). Oracle: specification
/// (what the steps read beside the configuration moves with those files
/// alone -- never with the modules' epochs, which are atomos's, nor with
/// the steps' own forms, which hold key material; roadmap M9.78 and the
/// review of 2026-12-24).
#[test]
fn what_the_steps_read_beside_a_configuration_moves_with_those_files_alone() {
    let read = |config: &str, epoch: u8| {
        plan::derive(&common::config(config), &with_users(epoch), &nothing())
            .expect("a plan")
            .read_beside(&nothing())
    };
    assert_eq!(read(TWO_USERS, 1), read(TWO_USERS, 2));
    assert_eq!(
        read(TWO_USERS, 1),
        read("users:\n  - name: nick\n    service: false\n", 1)
    );
    let reading = |order: [&'static str; 2], motd: &[u8]| {
        let mut aux = Auxiliary::new();
        aux.insert(
            Need::file("./motd"),
            atomos_cryptography::digest::content(motd),
        );
        aux.insert(
            Need::file("./issue"),
            atomos_cryptography::digest::content(b"static"),
        );
        let registry = Registry::new(
            vec![Box::new(Reads(order.into_iter().map(Need::file).collect()))],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("one module");
        plan::derive(&common::config(TWO_USERS), &registry, &aux)
            .expect("a plan")
            .read_beside(&aux)
    };
    assert_ne!(
        reading(["./motd", "./issue"], b"hello"),
        reading(["./motd", "./issue"], b"goodbye")
    );
    assert_eq!(
        reading(["./motd", "./issue"], b"hello"),
        reading(["./issue", "./motd"], b"hello")
    );
    assert_ne!(read(TWO_USERS, 1), reading(["./motd", "./issue"], b"hello"));
}
