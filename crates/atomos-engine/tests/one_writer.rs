// SPDX-License-Identifier: Apache-2.0

//! One file has one writer (§11c), whatever the cache holds.
//!
//! A second module that writes over a file, or takes it away, is refused with
//! both names. The refusal may not depend on whether the first module's step
//! ran or came from the cache: a build that is refused cold and accepted warm
//! is a build whose answer depends on what happened to be kept.

use atomos_engine::store::Cache;
use atomos_engine::{plan, run};
use atomos_modulekit::{Build, Module, Registry, Rootfs, Sources, Step};

/// What a test module does with its one path.
#[derive(Clone, Copy)]
enum Does {
    Write,
    Remove,
}

/// A module that writes or removes one path, after the modules named.
struct Touches {
    id: &'static str,
    after: &'static [&'static str],
    path: &'static str,
    does: Does,
}

impl Module for Touches {
    fn id(&self) -> &'static str {
        self.id
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(vec![Step::new(self.id, format!("touch {}", self.path))])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        let done = match self.does {
            Does::Write => build.image.write(self.path, self.id.as_bytes(), 0o644),
            Does::Remove => build.image.remove(self.path).map(|_| ()),
        };
        done.map_err(|source| atomos_modulekit::Error::tree(self.id, "touching", source))
    }
}

fn registry(second: Does) -> Registry {
    let mut registry = Registry::new();
    for module in [
        Touches {
            id: "first",
            after: &[],
            path: "/etc/one",
            does: Does::Write,
        },
        Touches {
            id: "second",
            after: &["first"],
            path: "/etc/one",
            does: second,
        },
    ] {
        registry.add(Box::new(module)).expect("registers");
    }
    registry
}

fn run_on(registry: &Registry, cache: &Cache) -> Result<run::Report, run::Error> {
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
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

#[test]
fn a_second_writer_is_refused_whether_or_not_the_first_came_from_the_cache() {
    let cold = run_on(&registry(Does::Write), &Cache::none()).expect_err("refused cold");
    assert!(matches!(cold, run::Error::Overwrites { .. }), "{cold}");

    // The first step kept, the second not: a warm build of the same plan.
    let workspace = std::env::temp_dir().join(format!("atomos-one-writer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&workspace);
    let cache = Cache::at(&workspace)
        .expect("a usable cache")
        .on("sha256:the-stand-in-base");
    let registry = registry(Does::Write);
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let mut first = Rootfs::new();
    first.write("/etc/one", b"first", 0o644).expect("written");
    let changed = first.take_changes();
    cache
        .keep(&plan.steps[0].key, &first, &changed)
        .expect("kept");

    let warm = run_on(&registry, &cache).expect_err("refused warm as well");
    let _ = std::fs::remove_dir_all(&workspace);
    assert!(matches!(warm, run::Error::Overwrites { .. }), "{warm}");
}

#[test]
fn taking_away_what_another_module_wrote_is_refused_like_writing_over_it() {
    let error = run_on(&registry(Does::Remove), &Cache::none()).expect_err("refused");
    let said = error.to_string();
    assert!(matches!(error, run::Error::Removes { .. }), "{said}");
    assert!(
        said.contains("second removes /etc/one, which first wrote"),
        "{said}"
    );
}

/// A module with two steps that write the same file: a module may change its
/// own mind.
struct Twice;

impl Module for Twice {
    fn id(&self) -> &'static str {
        "twice"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(vec![
            Step::new("twice", "write it").with("round", "1"),
            Step::new("twice", "write it again").with("round", "2"),
        ])
    }
    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        let round = step.inputs.get("round").map_or("", String::as_str);
        build
            .image
            .write("/etc/one", round.as_bytes(), 0o644)
            .map_err(|source| atomos_modulekit::Error::tree("twice", "writing", source))
    }
}

#[test]
fn a_module_may_write_its_own_file_again() {
    let mut registry = Registry::new();
    registry.add(Box::new(Twice)).expect("registers");
    run_on(&registry, &Cache::none()).unwrap_or_else(|error| panic!("{error}"));
}

#[test]
fn two_modules_putting_things_into_one_directory_are_both_accepted() {
    // A directory is where both of them put things, not a thing either of
    // them owns -- also when the second one's step comes from the cache with
    // the directory in it.
    let mut registry = Registry::new();
    for module in [
        Touches {
            id: "first",
            after: &[],
            path: "/etc/shared/one",
            does: Does::Write,
        },
        Touches {
            id: "second",
            after: &["first"],
            path: "/etc/shared/two",
            does: Does::Write,
        },
    ] {
        registry.add(Box::new(module)).expect("registers");
    }
    let workspace = std::env::temp_dir().join(format!("atomos-one-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&workspace);
    let cache = Cache::at(&workspace)
        .expect("a usable cache")
        .on("sha256:the-stand-in-base");
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
    let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
    let mut second = Rootfs::new();
    second
        .write("/etc/shared/one", b"first", 0o644)
        .expect("written");
    second.take_changes();
    second
        .restore(
            "/etc/shared",
            atomos_modulekit::rootfs::Entry::directory(0o755),
        )
        .expect("the directory, as a layer holds it");
    second
        .write("/etc/shared/two", b"second", 0o644)
        .expect("written");
    let changed = second.take_changes();
    cache
        .keep(&plan.steps[1].key, &second, &changed)
        .expect("kept");

    let ran = run_on(&registry, &cache).unwrap_or_else(|error| panic!("{error}"));
    let _ = std::fs::remove_dir_all(&workspace);
    assert_eq!(ran.reused, ["touch /etc/shared/two"], "{ran:?}");
}
