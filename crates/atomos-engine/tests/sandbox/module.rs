// SPDX-License-Identifier: Apache-2.0

//! A module's step and the sandbox behind it: what the build facility's
//! doors run and build, under its grant, run as the sandbox itself runs
//! them, a refusal heard as a module's, and the holder named in the log.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_modulekit::facility::Recipe;

use super::{path_only, sandbox_in, shell, with_a_shell};

/// What a module's step holds is the sandbox behind the trait, which runs
/// it as the sandbox itself does -- what the facility's door runs and
/// builds, under its grant, which the build's log names -- and says a
/// failure as a module's refusal.
pub(super) fn as_a_module_runs_it(work: &Path) {
    let sandbox = sandbox_in(work);
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: None,
    };
    let asked: &dyn atomos_modulekit::facility::Facility = &given;
    let mut tree = with_a_shell();
    asked
        .run(&mut tree, &shell("echo made > /made"), &path_only())
        .expect("ran");
    assert_eq!(
        tree.read("/made").map(<[u8]>::to_vec),
        Some(b"made\n".to_vec())
    );
    let Err(atomos_modulekit::sandbox::Refusal(said)) =
        asked.run(&mut tree, &shell("exit 3"), &path_only())
    else {
        panic!("a program that failed was a success");
    };
    assert!(said.contains("exit"), "{said}");

    // And a recipe, built as the sandbox builds it, through the facility's
    // door and under its grant (requirement M24.6, a recipe built through
    // the module interface; oracle: the output, and the refusal naming the
    // program's failure).
    let root = with_a_shell();
    let declared = BTreeMap::new();
    let built_by = Recipe {
        root: &root,
        sources: &[],
        declared: &declared,
        space: atomos_modulekit::facility::SPACE,
    };
    let recipe = |script: &str| asked.build(&built_by, &shell(script), &path_only());
    let built = recipe("echo made > /destination/made").expect("built");
    assert_eq!(built.read("/made"), Some(&b"made\n"[..]));
    let Err(atomos_modulekit::sandbox::Refusal(said)) = recipe("exit 3") else {
        panic!("a recipe whose program failed was built");
    };
    assert!(said.contains("exit"), "{said}");

    // And the build's log names the holder of every command it ran, a
    // recipe's as a run's (CONTRIBUTING §15.11; oracle: the log's lines, as
    // this test's own capture hears them).
    let named = shell(": the holder is named");
    let log = atomos_testkit::heard::listen();
    asked.run(&mut tree, &named, &path_only()).expect("ran");
    asked.build(&built_by, &named, &path_only()).expect("built");
    let heard = log.heard();
    drop(log);
    let holder = "under the build facility's grant (CONTRIBUTING ";
    let command = format!(": {}", named[0].join(" "));
    for sandbox in ["in the sandbox, ", "in the recipe's sandbox, "] {
        assert!(
            heard
                .iter()
                .any(|(_, line)| line.starts_with(&format!("{sandbox}{holder}"))
                    && line.ends_with(&command)),
            "{sandbox:?} names the holder of {command:?}: {heard:?}"
        );
    }
}
