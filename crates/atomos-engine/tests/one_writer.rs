// SPDX-License-Identifier: Apache-2.0

//! One file has one writer (§11c), whatever the cache holds.
//!
//! A second module that writes over a file, or takes it away, is refused with
//! both names. The refusal may not depend on whether the first module's step
//! ran or came from the cache: a build that is refused cold and accepted warm
//! is a build whose answer depends on what happened to be kept.

use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Legacy, Module};
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{Entry, Rootfs};
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

/// What a test module does with its one path.
#[derive(Clone, Copy)]
enum Touch {
    Write,
    /// Write, from a step whose configuration says it takes the file over.
    TakeOver,
    Remove,
    MakeDirectory,
}

/// A module that writes or removes one path, after the modules named.
struct Touches {
    id: &'static str,
    after: &'static [&'static str],
    path: &'static str,
    does: Touch,
}

impl Module for Touches {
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

impl Legacy for Touches {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        // Declared as a field of its own name, so a refusal can be seen to
        // say where the step that was refused was asked for.
        let step = Step::new(
            self.id(),
            format!("touch {}", self.path),
            atomos_modulekit::limit::Limit::minutes(1),
        )
        .reads_nothing()
        .writes(Place::path(self.path))
        .declared(
            self.id,
            atomos_config::error::Location { line: 3, column: 5 },
        );
        Ok(vec![if matches!(self.does, Touch::TakeOver) {
            step.taking_over(self.path)
        } else {
            step
        }])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        let done = match self.does {
            Touch::Write | Touch::TakeOver => {
                build.image.write(self.path, self.id.as_bytes(), 0o644)
            }
            Touch::Remove => build.image.remove(self.path).map(|_| ()),
            Touch::MakeDirectory => {
                build
                    .image
                    .directory(self.path, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            }
        };
        done.map_err(|source| atomos_modulekit::module::Error::tree(self.id(), "touching", source))
    }
}

/// Two modules on one path: the first writes it, and the second does what
/// it is told to after it.
fn two_on_one_path(second: Touch) -> Registry {
    two_on("/etc/one", second)
}

/// Two modules on `path`: the first writes it, and the second does what it
/// is told to after it.
fn two_on(path: &'static str, second: Touch) -> Registry {
    Registry::new(
        vec![
            Box::new(Touches {
                id: "first",
                after: &[],
                path,
                does: Touch::Write,
            }),
            Box::new(Touches {
                id: "second",
                after: &["first"],
                path,
                does: second,
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers")
}

fn run_on(registry: &Registry, cache: &Cache) -> Result<run::Report, run::Error> {
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, registry, &plan::Auxiliary::new()).expect("a plan");
    run::run(
        &plan,
        registry,
        &mut Rootfs::new(),
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        cache,
    )
}

/// Verifies: C-HARDENING-15.
#[test]
fn a_second_writer_is_refused_whether_or_not_the_first_came_from_the_cache() {
    let cold = run_on(&two_on_one_path(Touch::Write), &Cache::none()).expect_err("refused cold");
    assert!(
        matches!(cold, run::Error::Overwrites { .. }),
        "{}",
        atomos_error::said(&cold)
    );
    // And it says where the configuration asked for the step it refused (§6).
    assert!(
        cold.to_string()
            .contains("/etc/one, declared as `second` at line 3, column 5, which first wrote"),
        "{}",
        atomos_error::said(&cold)
    );

    // The first step kept, the second not: a warm build of the same plan.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-one-writer-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let workspace = temporary.path();
    let cache = Cache::at(workspace).expect("a usable cache");
    let registry = two_on_one_path(Touch::Write);
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let mut first = Rootfs::new();
    let first_record = first.recorded();
    first.write("/etc/one", b"first", 0o644).expect("written");
    let changed = first_record
        .take_changes(&mut first)
        .expect("in its record's custody");
    cache
        .keep(
            &plan.steps[0].key,
            &first,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let warm = run_on(&registry, &cache).expect_err("refused warm as well");
    assert!(
        matches!(warm, run::Error::Overwrites { .. }),
        "{}",
        atomos_error::said(&warm)
    );
}

/// A module that writes a path and says another may replace it.
struct Yields;

impl Module for Yields {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("yields")
    }
    fn replaceable(&self) -> &'static [&'static str] {
        &["etc/one"]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Yields {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("yields"),
                "write /etc/one",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(Place::path("/etc/one")),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        build
            .image
            .write("/etc/one", b"yields", 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("yields"),
                    "writing",
                    source,
                )
            })
    }
}

#[test]
fn a_file_its_writer_says_may_be_replaced_is_written_over_without_a_refusal() {
    // Declared where the file is written (§12): the one exception to one
    // writer, and the module that would notice says so itself.
    let registry = Registry::new(
        vec![
            Box::new(Yields),
            Box::new(Touches {
                id: "second",
                after: &["yields"],
                path: "/etc/one",
                does: Touch::Write,
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    run_on(&registry, &Cache::none())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
fn taking_away_what_another_module_wrote_is_refused_like_writing_over_it() {
    let error = run_on(&two_on_one_path(Touch::Remove), &Cache::none()).expect_err("refused");
    let said = error.to_string();
    assert!(matches!(error, run::Error::Removes { .. }), "{said}");
    assert!(
        said.contains(
            "second removes /etc/one, declared as `second` at line 3, column 5, which first wrote"
        ),
        "{said}"
    );
}

/// A module with two steps that write the same file: a module may change its
/// own mind.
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
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("twice"),
                "write it",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes(Place::path("/etc/one"))
            .with("round", "1"),
            Step::new(
                atomos_modulekit::module::ModuleId::new("twice"),
                "write it again",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .writes(Place::path("/etc/one"))
            .with("round", "2"),
        ])
    }

    fn run(
        &self,
        step: &Step,
        build: &mut Build<'_>,
    ) -> Result<(), atomos_modulekit::module::Error> {
        let round = step.inputs.get("round").map_or("", String::as_str);
        build
            .image
            .write("/etc/one", round.as_bytes(), 0o644)
            .map_err(|source| {
                atomos_modulekit::module::Error::tree(
                    atomos_modulekit::module::ModuleId::new("twice"),
                    "writing",
                    source,
                )
            })
    }
}

#[test]
fn a_step_whose_configuration_says_it_takes_a_file_over_may() {
    // Q-099: the one exception to one writer, and the configuration's to make
    // -- a copy that says `replaces_atomos` -- carried as the step's own
    // declaration of the path.
    let report = run_on(&two_on_one_path(Touch::TakeOver), &Cache::none())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(report.ran.len(), 2, "{report:?}");
    // And the take-over is kept, a stand-down of the first module's file the
    // build says as a conflict held until acknowledged (decision 0276,
    // CD-F1 (a); roadmap M3.169).
    assert_eq!(report.taken_over, vec![taken_from_first()]);
}

/// Verifies: REQ-RESOURCE-74. Technique: boundary, a take-over of a path
/// no other module writes. Oracle: specification (decision 0276 point 6: a
/// displacement needs a claim of atomos's to displace) -- nothing is taken
/// over, and no conflict is kept.
#[test]
fn a_step_that_takes_over_what_nobody_wrote_takes_nothing_over() {
    let alone = Registry::new(
        vec![Box::new(Touches {
            id: "second",
            after: &[],
            path: "/etc/one",
            does: Touch::TakeOver,
        })],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let report = run_on(&alone, &Cache::none())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(report.ran.len(), 1, "{report:?}");
    assert_eq!(report.taken_over, Vec::new());
}

/// Verifies: REQ-RESOURCE-74. Technique: boundary, a take-over of a path
/// that names no file of the system -- it holds a control character, which
/// the image holds and no object's spelling does. Oracle: specification
/// (decision 0276 point 6: what the build cannot judge it never passes as
/// safe; §11c: one file has one writer) -- no take-over it could say no
/// conflict of: the step is refused as writing over the first module's
/// file, never let through unsaid.
#[test]
fn a_take_over_of_a_path_that_names_no_file_is_refused_as_writing_over_it() {
    let refused =
        run_on(&two_on("/etc/o\u{1}ne", Touch::TakeOver), &Cache::none()).expect_err("refused");
    assert!(
        matches!(refused, run::Error::Overwrites { .. }),
        "{}",
        atomos_error::said(&refused)
    );
}

/// The take-over of `/etc/one` from `first` by the step `second` declares.
fn taken_from_first() -> atomos_config::conflicts::TakenOver {
    atomos_config::conflicts::TakenOver {
        path: atomos_objects::NormalPath::read("/etc/one")
            .unwrap_or_else(|refused| panic!("{}", refused.why)),
        writer: "first".to_owned(),
        by: Some((
            "second".to_owned(),
            atomos_config::error::Location { line: 3, column: 5 },
        )),
    }
}

/// Verifies: REQ-RESOURCE-74 (a take-over said whether or not its step
/// came from the cache). Technique: state transition, a warm build whose
/// both steps' results the cache holds, beside the cold one of
/// `a_step_whose_configuration_says_it_takes_a_file_over_may`. Oracle:
/// invariant (§11c: what a build answers may not depend on what happened
/// to be kept) -- the same take-over either way.
#[test]
fn a_take_over_is_kept_whether_or_not_its_step_came_from_the_cache() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-one-writer-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let cache = Cache::at(temporary.path()).expect("a usable cache");
    let registry = two_on_one_path(Touch::TakeOver);
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    for (step, written) in plan.steps.iter().zip([&b"first"[..], &b"second"[..]]) {
        let mut layer = Rootfs::new();
        let record = layer.recorded();
        layer.write("/etc/one", written, 0o644).expect("written");
        let changed = record
            .take_changes(&mut layer)
            .expect("in its record's custody");
        // What the module wrote itself is the file: the directory it lies
        // in is where both put things.
        let by_module = std::collections::BTreeSet::from(["etc/one".to_owned()]);
        cache
            .keep(
                &step.key,
                &layer,
                ((&changed, &by_module), &std::collections::BTreeSet::new()),
                (step.step.summary.as_str(), "a module"),
            )
            .expect("kept");
    }
    let warm =
        run_on(&registry, &cache).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(warm.reused.len(), 2, "{warm:?}");
    assert_eq!(warm.taken_over, vec![taken_from_first()]);
}

#[test]
fn a_module_may_write_its_own_file_again() {
    let registry = Registry::new(vec![Box::new(Twice)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], false)
    })
    .expect("registers");
    run_on(&registry, &Cache::none())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn two_modules_putting_things_into_one_directory_are_both_accepted() {
    // A directory is where both of them put things, not a thing either of
    // them owns -- also when the second one's step comes from the cache with
    // the directory in it.
    let registry = Registry::new(
        vec![
            Box::new(Touches {
                id: "first",
                after: &[],
                path: "/etc/shared/one",
                does: Touch::Write,
            }),
            Box::new(Touches {
                id: "second",
                after: &["first"],
                path: "/etc/shared/two",
                does: Touch::Write,
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-one-dir-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let workspace = temporary.path();
    let cache = Cache::at(workspace).expect("a usable cache");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let mut second = Rootfs::new();
    let second_record = second.recorded();
    second
        .write("/etc/shared/one", b"first", 0o644)
        .expect("written");
    second_record
        .take_changes(&mut second)
        .expect("in its record's custody");
    second
        .restore(
            "/etc/shared",
            atomos_modulekit::rootfs::Entry::directory(0o755),
        )
        .expect("the directory, as a layer holds it");
    second
        .write("/etc/shared/two", b"second", 0o644)
        .expect("written");
    let changed = second_record
        .take_changes(&mut second)
        .expect("in its record's custody");
    cache
        .keep(
            &plan.steps[1].key,
            &second,
            ((&changed, &changed), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let ran =
        run_on(&registry, &cache).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(ran.reused, ["touch /etc/shared/two"], "{ran:?}");
}

/// A module whose step hands the tree to the sandbox -- what came back holds
/// a package's file -- and also writes a file of its own.
struct InstallsAndWrites;

impl Module for InstallsAndWrites {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("installs")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for InstallsAndWrites {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("installs"),
                "install, and write its own",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(Place::path("/etc/from-a-package"))
            .writes(Place::path("/etc/ours")),
        ])
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        let tree = |source| {
            atomos_modulekit::module::Error::tree(
                atomos_modulekit::module::ModuleId::new("installs"),
                "writing",
                source,
            )
        };
        build.image.undergo(&[], from_a_package()).map_err(tree)?;
        build
            .image
            .write("/etc/ours", b"the module's", 0o644)
            .map_err(tree)
    }
}

/// What the sandbox leaves in this step: a package's file.
fn from_a_package() -> Vec<(String, Entry)> {
    vec![
        ("etc".to_owned(), Entry::directory(0o755)),
        (
            "etc/from-a-package".to_owned(),
            Entry::file("the package's", 0o644),
        ),
    ]
}

fn after_the_installing_one(path: &'static str) -> Registry {
    Registry::new(
        vec![
            Box::new(InstallsAndWrites),
            Box::new(Touches {
                id: "second",
                after: &["installs"],
                path,
                does: Touch::Write,
            }),
        ],
        |id| atomos_modulekit::registry::Derived::new([1; 32], id.word() == "installs"),
    )
    .expect("registers")
}

#[test]
fn what_a_module_wrote_is_its_own_even_in_a_step_that_ran_the_sandbox() {
    // The module wrote /etc/ours itself; that the same step also ran the
    // sandbox does not make the file the packages'.
    let error = run_on(&after_the_installing_one("/etc/ours"), &Cache::none())
        .expect_err("a second writer");
    assert!(
        matches!(
            &error,
            run::Error::Overwrites {
                first,
                ..
            } if first.word() == "installs"
        ),
        "{}",
        atomos_error::said(&error)
    );

    // What a package brought is nobody's to guard here.
    run_on(
        &after_the_installing_one("/etc/from-a-package"),
        &Cache::none(),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn and_a_step_from_the_cache_says_the_same() {
    // The layer marks which of its paths the module wrote, so the second
    // writer is refused warm as it is cold.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-one-writer-installs-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let workspace = temporary.path();
    let cache = Cache::at(workspace).expect("a usable cache");
    let registry = after_the_installing_one("/etc/ours");
    let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");

    // What the first step did, as it would have been kept.
    let mut first = Rootfs::new();
    let first_record = first.recorded();
    first.undergo(&[], from_a_package()).expect("a tree");
    first
        .write("/etc/ours", b"the module's", 0o644)
        .expect("written");
    let by_module = first.by_modules().clone();
    let changed = first_record
        .take_changes(&mut first)
        .expect("in its record's custody");
    cache
        .keep(
            &plan.steps[0].key,
            &first,
            ((&changed, &by_module), &std::collections::BTreeSet::new()),
            ("a step", "a module"),
        )
        .expect("kept");

    let warm = run_on(&registry, &cache).expect_err("refused warm as well");
    assert!(
        matches!(
            &warm,
            run::Error::Overwrites {
                first,
                ..
            } if first.word() == "installs"
        ),
        "{}",
        atomos_error::said(&warm)
    );
}

#[test]
fn two_modules_making_one_directory_are_both_accepted() {
    // A directory is where things go, not a thing either of them owns -- also
    // when each made it explicitly rather than by writing into it.
    let registry = Registry::new(
        vec![
            Box::new(Touches {
                id: "first",
                after: &[],
                path: "/srv/data",
                does: Touch::MakeDirectory,
            }),
            Box::new(Touches {
                id: "second",
                after: &["first"],
                path: "/srv/data",
                does: Touch::MakeDirectory,
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    run_on(&registry, &Cache::none())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// A module that takes a file away and puts a directory in its place.
struct MakesItADirectory;

impl Module for MakesItADirectory {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("second")
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        const FIRST: &[atomos_modulekit::module::ModuleId] =
            &[atomos_modulekit::module::ModuleId::new("first")];
        FIRST
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for MakesItADirectory {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(vec![
            Step::new(
                atomos_modulekit::module::ModuleId::new("second"),
                "make it a directory",
                atomos_modulekit::limit::Limit::minutes(1),
            )
            .reads_nothing()
            .writes(Place::path("/etc/one")),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        let tree = |source| {
            atomos_modulekit::module::Error::tree(
                atomos_modulekit::module::ModuleId::new("second"),
                "replacing",
                source,
            )
        };
        build.image.remove("/etc/one").map_err(tree)?;
        build
            .image
            .directory("/etc/one", 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .map_err(tree)
    }
}

#[test]
fn a_file_another_module_wrote_is_not_turned_into_a_directory_either() {
    let registry = Registry::new(
        vec![
            Box::new(Touches {
                id: "first",
                after: &[],
                path: "/etc/one",
                does: Touch::Write,
            }),
            Box::new(MakesItADirectory),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let error = run_on(&registry, &Cache::none()).expect_err("written over");
    assert!(
        matches!(error, run::Error::Overwrites { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_step_that_fails_says_which_of_the_steps_it_is() {
    // Counted from one, as a person counts them.
    let registry = Registry::new(
        vec![
            Box::new(Touches {
                id: "first",
                after: &[],
                path: "/etc/one",
                does: Touch::Write,
            }),
            Box::new(Touches {
                id: "second",
                after: &["first"],
                path: "/etc/one/below",
                does: Touch::Write,
            }),
        ],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let said = run_on(&registry, &Cache::none())
        .expect_err("nothing goes below a file")
        .to_string();
    assert!(
        said.starts_with("step 2 of 2, \"touch /etc/one/below\""),
        "{said}"
    );
}
