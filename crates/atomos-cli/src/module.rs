// SPDX-License-Identifier: Apache-2.0

//! `atomos module list` and `atomos module show`: the modules atomos builds
//! images from, as the registry holds them (Q-464, roadmap M3.60) -- each
//! with what it needs on its machine and in its project, what it comes
//! after, and which modules need it. Read from the registry's one graph,
//! never from a list of its own: what is said here is what `validate` and a
//! build close a machine's modules over.

use atomos_error::{Context as _, Error};
use atomos_modulekit::module::{Module, ModuleId};
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::registry::{Registry, Unmet};
use atomos_output::{Output, Summary};

/// Whether the project `places` are machines of meets every need its
/// machines' modules have in their project (Q-464): every machine of it read
/// and its modules worked out, whichever of them the command was given --
/// what one machine needs may be on another that is not -- and a need no
/// machine meets refused, naming the machine best suited to carry it.
/// Nothing is placed across machines, and nothing is silent: `validate`
/// asks before it says any machine valid, and every build before it builds
/// -- judged once for the command, where it is met ([`crate::reading::Resolution::met`]).
/// Where a machine's file of the project is refused, a command about a
/// machine alone, or a pair, judges the needs of every machine assembled
/// with it ([`crate::reading::Resolution::machine`]), and a need only a
/// machine whose file is refused may meet stops it, naming that file before
/// its refusal. An image, which no project has, meets everything.
///
/// Answers every need no machine meets
/// ([`atomos_modulekit::registry::Unmet`]), apart from what kept the
/// project from being judged: a caller refuses the first at once, and may
/// let a machine's own reading say the second. The proofs of the
/// firewall's rulesets made here are kept in `proofs`, the command's, for
/// its plans of the machines as bound wherever a ruleset and all it is
/// proved with are the same (D-20261230-0330).
///
/// # Errors
///
/// A machine of the project that does not read or whose modules refuse it.
pub(crate) fn needs_met(
    places: &[crate::reading::Place],
    proofs: &Kept,
) -> Result<Result<(), Unmet>, Error> {
    let Some(crate::reading::Place::Machine { project, .. }) = places.first() else {
        return Ok(Ok(()));
    };
    let alone: Vec<&str> = places
        .iter()
        .filter_map(|place| match place {
            crate::reading::Place::Machine {
                name, whole: false, ..
            } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    met_of(
        &|| atomos_modules::registry().context("building the module registry"),
        project,
        (&alone, proofs),
    )
}

/// [`needs_met`] of the project as `resolution` read it, the machines
/// `alone` named each as a command about it alone has it, by the registry
/// `registry` makes: where no machine's file of the project is refused,
/// every machine's needs, judged once for the command; otherwise the needs
/// of every machine assembled with each of `alone`
/// ([`crate::reading::Resolution::beside`]) -- the first unmet, and where
/// another machine's file is refused, which may meet it, a refusal naming
/// that file before its refusals, as a fact the machine is told of it. The
/// proofs of the firewall's rulesets made are kept in `proofs`, the
/// command's.
fn met_of(
    registry: &dyn Fn() -> Result<Registry, Error>,
    resolution: &crate::reading::Resolution,
    (alone, proofs): (&[&str], &Kept),
) -> Result<Result<(), Unmet>, Error> {
    let mut beside = Vec::with_capacity(alone.len());
    for name in alone {
        match resolution.beside(name)? {
            Some(assembled) => beside.push(assembled),
            // No file of the project refused: every machine is assembled
            // with every other.
            None => break,
        }
    }
    if beside.is_empty() {
        // Judged once for the command: every build of one of its machines
        // asks.
        return resolution.met(|machines| met(&registry()?, machines, proofs));
    }
    let registry = registry()?;
    for crate::reading::Beside { machines, refused } in beside {
        let Err(unmet) = met(&registry, &machines, proofs)? else {
            continue;
        };
        let mut refusals = refused.into_iter();
        let Some(first) = refusals.next() else {
            return Ok(Err(unmet));
        };
        let said = format!(
            "{}; the file of {} is refused, and may have it",
            atomos_error::said(&unmet),
            first.machines.join(" and ")
        );
        let refusal = atomos_config::error::Error::several(
            first.refusal,
            refusals.map(|one| one.refusal).collect(),
        );
        return Err(Error::from(refusal).context(said));
    }
    Ok(Ok(()))
}

/// [`needs_met`] over `machines`, each read and assembled: each asked of
/// every module once, as its project assembles it, with its claims as it
/// is assembled -- the one derivation of them the command's every reader of
/// the machine as read reads ([`crate::reading::Machine`]). Never of a
/// machine as a command binds it -- its steps carry the root, the SSH
/// authority and the sockets bound (REQ-BUILD-770) -- and never served for a
/// plan, which is of a machine as bound: the two configurations are asked
/// apart, and only what is kept by its whole key, the firewall's proof, is
/// the same for both.
fn met(
    registry: &Registry,
    machines: &[crate::reading::Machine],
    proofs: &Kept,
) -> Result<Result<(), Unmet>, Error> {
    // As validating plans: against no material, which no module's choice of
    // whether it has work depends on.
    let generated = atomos_modulekit::material::Generated::unknown();
    let mut modules = Vec::with_capacity(machines.len());
    for crate::reading::Machine { name, config, .. } in machines {
        let asking = atomos_modulekit::module::Asking::new(config, proofs);
        let instances = atomos_engine::plan::Answers::of(&asking, registry, &generated)
            .and_then(|asked| asked.modules(registry))
            .with_context(|| format!("{name}: working out the machine's modules"))?;
        modules.push((name.as_str(), instances));
    }
    let modules: Vec<(&str, &atomos_modulekit::instances::Instances)> = modules
        .iter()
        .map(|(name, instances)| (*name, instances))
        .collect();
    Ok(registry.in_project(&modules))
}

/// `atomos module list`: every module in the order its steps run, by
/// level, each with its needs.
///
/// # Errors
///
/// A registry that cannot be made, which is a mistake in the modules.
pub(crate) fn list(output: &Output) -> Result<(), Error> {
    let registry = atomos_modules::registry().context("building the module registry")?;
    output.summary(&listed(&registry));
    Ok(())
}

/// The registry's modules, level by level, each with its needs.
fn listed(registry: &Registry) -> Summary {
    let mut summary = Summary::new("Modules");
    for (level, modules) in registry.levels().iter().enumerate() {
        summary.section(format!("Level {}", level + 1));
        for &id in modules {
            let needs = registry.get(id).map_or_else(String::new, needs);
            summary.row([id.to_string(), needs]);
        }
    }
    summary
}

/// What `module` needs, in words, or nothing where it needs nothing.
fn needs(module: &dyn Module) -> String {
    let mut said = Vec::new();
    if !module.same_machine().is_empty() {
        said.push(format!(
            "needs {} on its machine",
            joined(module.same_machine())
        ));
    }
    if !module.in_project().is_empty() {
        said.push(format!(
            "needs {} in its project",
            joined(module.in_project())
        ));
    }
    said.join("; ")
}

/// `atomos module show <name>`: one module's needs, its order and its
/// users.
///
/// # Errors
///
/// A name no module is registered under, and a registry that cannot be
/// made.
pub(crate) fn show(name: &str, output: &Output) -> Result<(), Error> {
    let registry = atomos_modules::registry().context("building the module registry")?;
    output.summary(&shown(&registry, name)?);
    Ok(())
}

/// What `atomos module show` says of the module `name`.
fn shown(registry: &Registry, name: &str) -> Result<Summary, Error> {
    let module = registry.named(name).with_context(|| {
        format!(
            "no module is registered as {name:?}: `atomos module list` names every one, in the \
             order their steps run"
        )
    })?;
    let id = module.id();
    let level = registry
        .levels()
        .iter()
        .position(|level| level.contains(&id))
        .map_or(0, |at| at + 1);
    let mut summary = Summary::new(format!("Module {id}"));
    summary.row(["Level", &level.to_string()]);
    summary.row(["On its machine", &or_nothing(module.same_machine())]);
    summary.row(["In its project", &or_nothing(module.in_project())]);
    summary.row(["Comes after", &or_nothing(module.after())]);
    summary.row(["Needed by", &or_nothing(&registry.users(id))]);
    Ok(summary)
}

/// `ids` by name, joined, or "nothing".
fn or_nothing(ids: &[ModuleId]) -> String {
    if ids.is_empty() {
        "nothing".to_owned()
    } else {
        joined(ids)
    }
}

/// `ids` by name, joined by commas.
fn joined(ids: &[ModuleId]) -> String {
    ids.iter()
        .map(|id| id.word())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use atomos_config::schema::Config;
    use atomos_modulekit::build::Build;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
    use atomos_modulekit::proofs::Kept;
    use atomos_modulekit::registry::Registry;
    use atomos_modulekit::step::Step;
    use atomos_output::Summary;

    use super::{listed, met, met_of, needs_met, shown};

    const DASHBOARD: ModuleId = ModuleId::new("dashboard");
    const STORE: ModuleId = ModuleId::new("store");
    const VIEWER: ModuleId = ModuleId::new("viewer");

    /// A module that declares, and does nothing.
    struct Declaring(ModuleId, &'static [ModuleId], &'static [ModuleId]);

    impl Module for Declaring {
        fn id(&self) -> ModuleId {
            self.0
        }
        fn same_machine(&self) -> &'static [ModuleId] {
            self.1
        }
        fn in_project(&self) -> &'static [ModuleId] {
            self.2
        }
    }

    /// A module that plans one step on the machine `on`, and on no other,
    /// and needs `in_project` in its project.
    struct Planning(ModuleId, &'static str, &'static [ModuleId]);

    impl Module for Planning {
        fn id(&self) -> ModuleId {
            self.0
        }
        fn in_project(&self) -> &'static [ModuleId] {
            self.2
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Planning {
        fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
            Ok(if config.name.value == self.1 {
                vec![Step::new(
                    self.0,
                    "be there",
                    atomos_modulekit::limit::Limit::minutes(1),
                )]
            } else {
                Vec::new()
            })
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// A module that refuses the configuration of the machine `on`.
    struct Refusing(&'static str);

    impl Module for Refusing {
        fn id(&self) -> ModuleId {
            STORE
        }

        fn legacy(&self) -> Option<&dyn Legacy> {
            Some(self)
        }
    }

    impl Legacy for Refusing {
        fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
            if config.name.value == self.0 {
                return Err(Error::Unsupported {
                    module: STORE,
                    problem: "no store here".to_owned(),
                });
            }
            Ok(Vec::new())
        }

        fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
            Ok(())
        }
    }

    /// A project of two machines, `viewer` and `storage`, in `at`: its file.
    fn project(at: &std::path::Path) -> std::path::PathBuf {
        let file = at.join("atomos.project.yaml");
        std::fs::write(
            &file,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\n\
             networks:\n  - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  \
             - name: viewer\n    instances: one\n  - name: storage\n    instances: one\n",
        )
        .expect("a project");
        for (machine, address) in [("viewer", "10.9.0.2"), ("storage", "10.9.0.20")] {
            std::fs::write(
                at.join(format!("{machine}.atomos.yaml")),
                format!("networks:\n  - network: lab\n    address: {address}\n"),
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(at).expect("its choices written");
        file
    }

    fn registry() -> Registry {
        Registry::new(
            vec![
                Box::new(Declaring(DASHBOARD, &[STORE], &[VIEWER])),
                Box::new(Declaring(STORE, &[], &[])),
                Box::new(Declaring(VIEWER, &[], &[])),
            ],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("a registry")
    }

    /// Requirement: `atomos module list` says every module of the registry
    /// by level with its needs on its machine and in its project (M3.60).
    /// Technique: partition -- a module with both kinds of need, one with
    /// none. Oracle: the declarations, written out.
    #[test]
    fn the_list_is_every_module_by_level_with_its_needs() {
        let mut expected = Summary::new("Modules");
        expected.section("Level 1");
        expected.row(["store", ""]);
        expected.row(["viewer", ""]);
        expected.section("Level 2");
        expected.row([
            "dashboard",
            "needs store on its machine; needs viewer in its project",
        ]);
        assert_eq!(listed(&registry()), expected);
    }

    /// Requirement: `atomos module show` says a module's needs, its order
    /// and its users, and refuses a name no module has, saying where the
    /// names are. Technique: partition. Oracle: the declarations.
    #[test]
    fn a_module_is_shown_with_its_needs_and_its_users_or_refused_by_name() {
        let mut expected = Summary::new("Module store");
        expected.row(["Level", "1"]);
        expected.row(["On its machine", "nothing"]);
        expected.row(["In its project", "nothing"]);
        expected.row(["Comes after", "nothing"]);
        expected.row(["Needed by", "dashboard"]);
        assert_eq!(shown(&registry(), "store").expect("a module"), expected);

        let refused = shown(&registry(), "metrics").expect_err("no such module");
        assert_eq!(
            refused.to_string(),
            "no module is registered as \"metrics\": `atomos module list` names every one, in \
             the order their steps run"
        );
    }

    /// Requirement: a need in the project is met by any machine of the
    /// project, whichever machines a command was given, and a need no
    /// machine meets is refused naming the best-suited machine (Q-464).
    /// Technique: partition -- the need met on another machine, and met by
    /// none. Oracle: Q-464's words, written out.
    #[test]
    fn a_need_in_the_project_is_met_by_any_of_its_machines_or_refused() {
        let at = tempfile::Builder::new()
            .prefix("atomos-cli-module-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let project = crate::reading::resolution(&file).expect("the project reads");
        let machines = project.machines().expect("its machines read");
        let registry = Registry::new(
            vec![
                Box::new(Planning(DASHBOARD, "viewer", &[STORE])),
                Box::new(Planning(STORE, "storage", &[])),
            ],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("a registry");
        // The dashboard on `viewer`, its store on `storage`: met.
        met(&registry, machines, &Kept::new())
            .expect("every machine planned")
            .expect("met by storage");
        // With no machine planning the store: refused, naming where.
        let nowhere = Registry::new(
            vec![
                Box::new(Planning(DASHBOARD, "viewer", &[STORE])),
                Box::new(Planning(STORE, "elsewhere", &[])),
            ],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("a registry");
        let refused = met(&nowhere, machines, &Kept::new())
            .expect("every machine planned")
            .expect_err("met by nobody");
        assert_eq!(
            refused.to_string(),
            "dashboard on viewer needs store in its project, and no machine of the project has \
             it; nothing is placed across machines (Q-464). The machine best suited to carry it \
             is viewer, where it would bring store"
        );
    }

    /// Requirement: what a machine needs in its project is judged against
    /// every machine of it, also where one machine alone is validated or
    /// built (Q-464; the review of moduleclosure, finding 1). Technique:
    /// fault injection -- the machine not given does not read. Oracle: its
    /// file is named, so it was read.
    #[test]
    fn one_machine_given_is_judged_against_every_machine_of_its_project() {
        let at = tempfile::Builder::new()
            .prefix("atomos-cli-module-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let viewer = crate::reading::machine_of(&file, "viewer");
        needs_met(std::slice::from_ref(&viewer), &Kept::new())
            .expect("every machine reads")
            .expect("nothing unmet");
        std::fs::write(at.path().join("storage.atomos.yaml"), "networks: [\n")
            .expect("a machine that does not read");
        // Read anew, as the next command reads it.
        let viewer = crate::reading::machine_of(&file, "viewer");
        let refused =
            needs_met(std::slice::from_ref(&viewer), &Kept::new()).expect_err("storage is read");
        assert!(
            atomos_error::said(refused.as_ref()).contains("storage.atomos.yaml"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        // An image is no project's, and meets everything.
        needs_met(
            &[crate::reading::Place::File(at.path().join("image.efi"))],
            &Kept::new(),
        )
        .expect("no project")
        .expect("nothing to meet");
    }

    /// Verifies: REQ-CONFIG-377, REQ-CONFIG-712. Technique: partition. Oracle: specification.
    ///
    /// A command about one machine judges the needs of every machine
    /// assembled with it: with every file read, the project's, whichever
    /// machine is asked (Q-464); with another machine's file refused, the
    /// needs of those read, and a need only the refused machine may meet
    /// stops it, naming that machine's file (R82-12).
    #[test]
    fn a_machine_asked_alone_is_judged_by_the_needs_of_the_machines_assembled_with_it() {
        let at = tempfile::Builder::new()
            .prefix("atomos-cli-module-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = project(at.path());
        let planned = |store: &'static str| {
            Registry::new(
                vec![
                    Box::new(Planning(DASHBOARD, "viewer", &[STORE])),
                    Box::new(Planning(STORE, store, &[])),
                ],
                |_| atomos_modulekit::registry::Derived::new([1; 32], false),
            )
            .map_err(atomos_error::Error::from)
        };
        let unmet = |store: &'static str, asked: &str| {
            let resolution = crate::reading::resolution(&file).expect("the project reads");
            met_of(&|| planned(store), &resolution, (&[asked], &Kept::new()))
                .expect("every machine planned")
                .map_err(|unmet| atomos_error::said(&unmet))
        };
        // The store on the storage: met, whichever is asked.
        assert_eq!(unmet("storage", "viewer"), Ok(()));
        assert_eq!(unmet("storage", "storage"), Ok(()));
        // On no machine: the viewer's need refuses the storage too.
        let why = unmet("elsewhere", "storage").expect_err("met by nobody");
        assert!(why.starts_with("dashboard on viewer needs store"), "{why}");
        // The storage's file refused: the viewer is told nothing of it, but
        // its need of a store only the storage has stops it, naming the
        // storage's file and its refusal.
        let storage = at.path().join("storage.atomos.yaml");
        let text = std::fs::read_to_string(&storage).expect("the storage");
        std::fs::write(&storage, format!("{text}colour: blue\n")).expect("refused");
        let resolution = crate::reading::resolution(&file).expect("the project reads");
        let stopped = met_of(
            &|| planned("storage"),
            &resolution,
            (&["viewer"], &Kept::new()),
        )
        .map(|_| ())
        .expect_err("only storage meets it");
        let why = atomos_error::said(stopped.as_ref());
        assert!(why.starts_with("dashboard on viewer needs store"), "{why}");
        assert!(
            why.contains("the file of storage is refused, and may have it")
                && why.contains("colour"),
            "{why}"
        );
    }

    /// Verifies: REQ-BUILD-770. Technique: fault-injection -- a module
    /// refusing one machine of a project whose dashboard needs a store no
    /// machine has. Oracle: specification -- the machine's name and the
    /// module's words, written out.
    ///
    /// A machine whose modules refuse its configuration keeps the project
    /// from being judged, and the refusal names the machine (§6: which
    /// one, and why) -- before any need is judged, so that the need no
    /// machine meets beside it is not said (Q-464: every machine answered
    /// first). Each machine asked once, as its project assembles it, the
    /// refusal keeps its order and its words.
    #[test]
    fn a_machine_whose_modules_refuse_it_is_named_and_nothing_is_judged() {
        let at = tempfile::Builder::new()
            .prefix("atomos-cli-module-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = crate::reading::resolution(&project(at.path())).expect("the project reads");
        let machines = project.machines().expect("its machines read");
        let registry = Registry::new(
            vec![
                Box::new(Planning(DASHBOARD, "viewer", &[STORE])),
                Box::new(Refusing("storage")),
            ],
            |_| atomos_modulekit::registry::Derived::new([1; 32], false),
        )
        .expect("a registry");
        let refused = met(&registry, machines, &Kept::new()).expect_err("storage refused");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "storage: working out the machine's modules: planning: store: no store here"
        );
    }
}
